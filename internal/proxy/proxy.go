// Package proxy is the core's local HTTP proxy: CONNECT for https and wss, absolute-form requests
// for http and ws (an Upgrade passes through), with split resolution.
//
//   - A name equal to the zone (edge.domain) or ending in ".<zone>" is resolved by DNS over the
//     tunnel. Its answer must lie in an allowed network (the tunnel network or a routed one), and is
//     dialled through the tunnel; an answer outside them is refused, never dialled.
//   - An IP literal in an allowed network is dialled through the tunnel; any other is dialled
//     directly.
//   - Every other name is resolved and dialled directly, outside the tunnel.
//
// Close closes every connection the proxy dialled or took over, and refuses new ones.
package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Route names which way a connection left.
type Route string

const (
	RouteTunnel Route = "tunnel"
	RouteDirect Route = "direct"
)

// DialTimeout bounds one dial, resolution included.
const DialTimeout = 10 * time.Second

// Dialer opens a TCP connection: the netstack's DialContext for the tunnel, net.Dialer's for the
// phone's own network, a fake in tests.
type Dialer func(ctx context.Context, network, address string) (net.Conn, error)

// Lookup resolves an in-zone name through the tunnel.
type Lookup func(ctx context.Context, host string) ([]netip.Addr, error)

// ErrRefused is an in-zone name whose answer lies outside every allowed network.
var ErrRefused = errors.New("refused")

// ErrClosed is a request that arrives after Close.
var ErrClosed = errors.New("the proxy is closed")

// Proxy is the HTTP handler. Build it with New.
type Proxy struct {
	zone       string
	allowed    []netip.Prefix
	lookup     Lookup
	tunnelDial Dialer
	directDial Dialer
	logf       func(format string, args ...any)

	forward   *httputil.ReverseProxy
	transport *http.Transport

	mu     sync.Mutex
	closed bool
	conns  map[*tracked]struct{}
}

// New builds the proxy. logf may be nil.
func New(zone string, allowed []netip.Prefix, lookup Lookup, tunnelDial, directDial Dialer, logf func(string, ...any)) *Proxy {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	p := &Proxy{
		zone:       strings.ToLower(strings.TrimSuffix(zone, ".")),
		allowed:    allowed,
		lookup:     lookup,
		tunnelDial: tunnelDial,
		directDial: directDial,
		logf:       logf,
		conns:      map[*tracked]struct{}{},
	}
	p.transport = &http.Transport{
		Proxy:                 nil, // never chain to another proxy
		DialContext:           p.Dial,
		MaxIdleConns:          16,
		IdleConnTimeout:       30 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
	p.forward = &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.Out.URL = r.In.URL // absolute-form: the target is the request's own URL
			r.Out.Host = r.In.Host
		},
		Transport: p.transport,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			status := statusFor(err)
			p.logf("%s host=%s status=%d (%v)", r.Method, r.Host, status, err)
			http.Error(w, err.Error(), status)
		},
	}
	return p
}

// InZone says whether host is the zone or a name under it, ignoring case and a trailing dot.
func InZone(host, zone string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	zone = strings.ToLower(strings.TrimSuffix(zone, "."))
	if zone == "" || host == "" {
		return false
	}
	return host == zone || strings.HasSuffix(host, "."+zone)
}

func (p *Proxy) isAllowed(addr netip.Addr) bool {
	for _, prefix := range p.allowed {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// decide is where host:port goes: the route, and the address to dial on it.
func (p *Proxy) decide(ctx context.Context, host, port string) (Route, string, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if p.isAllowed(addr) {
			return RouteTunnel, net.JoinHostPort(addr.String(), port), nil
		}
		return RouteDirect, net.JoinHostPort(addr.String(), port), nil
	}
	if !InZone(host, p.zone) {
		return RouteDirect, net.JoinHostPort(host, port), nil
	}
	addrs, err := p.lookup(ctx, host)
	if err != nil {
		return RouteTunnel, "", err
	}
	for _, addr := range addrs {
		if addr = addr.Unmap(); p.isAllowed(addr) {
			return RouteTunnel, net.JoinHostPort(addr.String(), port), nil
		}
	}
	return RouteTunnel, "", fmt.Errorf("%w: %s resolves to %v, outside the tunnel's networks", ErrRefused, host, addrs)
}

// Dial opens a tracked connection to address by the split rule. It is the forward transport's
// dialer, and CONNECT's.
func (p *Proxy) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	c, _, err := p.dial(ctx, network, address)
	return c, err
}

func (p *Proxy) dial(ctx context.Context, network, address string) (net.Conn, Route, error) {
	if p.isClosed() {
		return nil, "", ErrClosed
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil || host == "" {
		return nil, "", fmt.Errorf("%q is not host:port", address)
	}
	ctx, cancel := context.WithTimeout(ctx, DialTimeout)
	defer cancel()
	route, target, err := p.decide(ctx, host, port)
	if err != nil {
		return nil, route, err
	}
	dial := p.directDial
	if route == RouteTunnel {
		dial = p.tunnelDial
	}
	c, err := dial(ctx, network, target)
	if err != nil {
		return nil, route, err
	}
	t, err := p.track(c)
	if err != nil {
		return nil, route, err
	}
	return t, route, nil
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodConnect:
		p.connect(w, r)
	case r.URL.IsAbs() && r.URL.Scheme == "http":
		if p.isClosed() {
			http.Error(w, ErrClosed.Error(), http.StatusServiceUnavailable)
			return
		}
		// Without full duplex the server closes the request body when the answer starts. The
		// transport may still be reading that body's end; the failed read makes it close the
		// upstream connection under the answer (qits-4371).
		if err := http.NewResponseController(w).EnableFullDuplex(); err != nil {
			p.logf("%s host=%s no full duplex, the answer can be cut (%v)", r.Method, r.Host, err)
		}
		p.forward.ServeHTTP(w, r)
	default:
		p.logf("%s host=%s status=%d (not a proxy request)", r.Method, r.Host, http.StatusBadRequest)
		http.Error(w, "this is a proxy: CONNECT, or an absolute-form http:// request", http.StatusBadRequest)
	}
}

func (p *Proxy) connect(w http.ResponseWriter, r *http.Request) {
	upstream, route, err := p.dial(r.Context(), "tcp", r.Host)
	if err != nil {
		status := statusFor(err)
		p.logf("CONNECT host=%s route=%s status=%d (%v)", r.Host, orDash(route), status, err)
		http.Error(w, err.Error(), status)
		return
	}
	defer upstream.Close()
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "the connection cannot be hijacked", http.StatusInternalServerError)
		return
	}
	raw, buffered, err := hijacker.Hijack()
	if err != nil {
		p.logf("CONNECT host=%s route=%s status=%d (%v)", r.Host, route, http.StatusInternalServerError, err)
		return
	}
	client, err := p.track(raw)
	if err != nil {
		raw.Close()
		return
	}
	defer client.Close()
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}
	p.logf("CONNECT host=%s route=%s status=%d", r.Host, route, http.StatusOK)
	// Whatever the client sent after the request, already read into the server's buffer, belongs
	// upstream too.
	var fromClient io.Reader = client
	if n := buffered.Reader.Buffered(); n > 0 {
		pending, _ := buffered.Reader.Peek(n)
		fromClient = io.MultiReader(strings.NewReader(string(pending)), client)
	}
	splice(client, fromClient, upstream)
}

// Close closes every tracked connection and the forward transport's idle ones, and refuses new
// requests. It is idempotent.
func (p *Proxy) Close() {
	p.mu.Lock()
	p.closed = true
	conns := p.conns
	p.conns = map[*tracked]struct{}{}
	p.mu.Unlock()
	for c := range conns {
		c.Conn.Close()
	}
	p.transport.CloseIdleConnections()
}

// Open is the number of connections the proxy holds: for tests.
func (p *Proxy) Open() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.conns)
}

func (p *Proxy) isClosed() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.closed
}

func (p *Proxy) track(c net.Conn) (net.Conn, error) {
	t := &tracked{Conn: c, p: p}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		c.Close()
		return nil, ErrClosed
	}
	p.conns[t] = struct{}{}
	return t, nil
}

// tracked is a connection the proxy closes on Close; closing it forgets it.
type tracked struct {
	net.Conn
	p    *Proxy
	once sync.Once
}

func (t *tracked) Close() error {
	t.once.Do(func() {
		t.p.mu.Lock()
		delete(t.p.conns, t)
		t.p.mu.Unlock()
	})
	return t.Conn.Close()
}

// CloseWrite half-closes where the connection can, else closes it.
func (t *tracked) CloseWrite() error {
	if cw, ok := t.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return t.Close()
}

// splice copies both ways until both sides are done, half-closing as each direction ends.
func splice(client net.Conn, fromClient io.Reader, upstream net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		io.Copy(upstream, fromClient)
		upstream.(interface{ CloseWrite() error }).CloseWrite()
	}()
	go func() {
		defer wg.Done()
		io.Copy(client, upstream)
		client.(interface{ CloseWrite() error }).CloseWrite()
	}()
	wg.Wait()
}

func statusFor(err error) int {
	switch {
	case errors.Is(err, ErrRefused):
		return http.StatusForbidden
	case errors.Is(err, ErrClosed):
		return http.StatusServiceUnavailable
	default:
		return http.StatusBadGateway
	}
}

func orDash(r Route) string {
	if r == "" {
		return "-"
	}
	return string(r)
}

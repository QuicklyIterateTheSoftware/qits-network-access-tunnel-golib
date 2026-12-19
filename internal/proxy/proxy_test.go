package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestInZone(t *testing.T) {
	for host, want := range map[string]bool{
		"wohlben.eu": true, "x.qits.wohlben.eu": true, "X.Qits.Wohlben.EU.": true,
		"notwohlben.eu": false, "wohlben.eu.evil": false, "": false,
	} {
		if InZone(host, "wohlben.eu.") != want {
			t.Errorf("InZone(%q) = %v", host, !want)
		}
	}
	if InZone("x", "") {
		t.Error("an empty zone holds a name")
	}
}

// recorder stands in for both dialers: it records where each route was asked to dial, and dials
// the local server instead.
type recorder struct {
	mu     sync.Mutex
	dialed []string
	target string
}

func (r *recorder) dialer(route Route) Dialer {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		r.mu.Lock()
		r.dialed = append(r.dialed, string(route)+" "+address)
		r.mu.Unlock()
		return (&net.Dialer{}).DialContext(ctx, network, r.target)
	}
}

func (r *recorder) all() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.Join(r.dialed, ",")
}

func newProxy(t *testing.T, names map[string][]netip.Addr) (*Proxy, *recorder, *httptest.Server) {
	t.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "hello %s %s", r.Host, r.URL.Path)
	}))
	t.Cleanup(upstream.Close)
	rec := &recorder{target: upstream.Listener.Addr().String()}
	lookup := func(ctx context.Context, host string) ([]netip.Addr, error) {
		if a, ok := names[host]; ok {
			return a, nil
		}
		return nil, errors.New("no such host")
	}
	allowed := []netip.Prefix{netip.MustParsePrefix("100.96.0.0/24"), netip.MustParsePrefix("10.231.0.0/20")}
	p := New("wohlben.eu", allowed, lookup, rec.dialer(RouteTunnel), rec.dialer(RouteDirect), t.Logf)
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	return p, rec, srv
}

func TestTheSplitRule(t *testing.T) {
	p, rec, _ := newProxy(t, map[string][]netip.Addr{
		"x.qits.wohlben.eu":      {netip.MustParseAddr("100.96.0.1")},
		"mirror.qits.wohlben.eu": {netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("10.231.0.7")},
		"evil.qits.wohlben.eu":   {netip.MustParseAddr("192.0.2.1")},
	})
	for _, c := range []struct{ address, want string }{
		{"x.qits.wohlben.eu:443", "tunnel 100.96.0.1:443"},
		{"mirror.qits.wohlben.eu:443", "tunnel 10.231.0.7:443"},
		{"example.org:443", "direct example.org:443"},
		{"10.231.0.9:80", "tunnel 10.231.0.9:80"},
		{"192.0.2.9:80", "direct 192.0.2.9:80"},
	} {
		rec.dialed = nil
		c2, err := p.Dial(context.Background(), "tcp", c.address)
		if err != nil {
			t.Fatalf("%s: %v", c.address, err)
		}
		c2.Close()
		if got := rec.all(); got != c.want {
			t.Errorf("%s dialled %q, want %q", c.address, got, c.want)
		}
	}
	rec.dialed = nil
	if _, err := p.Dial(context.Background(), "tcp", "evil.qits.wohlben.eu:443"); !errors.Is(err, ErrRefused) {
		t.Fatalf("an answer outside the networks: %v", err)
	}
	if _, err := p.Dial(context.Background(), "tcp", "nope.qits.wohlben.eu:443"); err == nil {
		t.Fatal("an unresolvable in-zone name dialled")
	}
	if got := rec.all(); got != "" {
		t.Fatalf("refused names were dialled: %s", got)
	}
	if p.Open() != 0 {
		t.Fatalf("%d connections left open", p.Open())
	}
}

func TestAnAbsoluteFormRequestIsForwarded(t *testing.T) {
	_, rec, srv := newProxy(t, map[string][]netip.Addr{"x.qits.wohlben.eu": {netip.MustParseAddr("100.96.0.1")}})
	proxyURL, _ := url.Parse(srv.URL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 5 * time.Second}
	resp, err := client.Get("http://x.qits.wohlben.eu/page")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "hello x.qits.wohlben.eu /page" {
		t.Fatalf("body %q", body)
	}
	if rec.all() != "tunnel 100.96.0.1:80" {
		t.Fatalf("dialled %s", rec.all())
	}
}

func TestARefusedNameIs403AndANonProxyRequestIs400(t *testing.T) {
	_, _, srv := newProxy(t, map[string][]netip.Addr{"evil.wohlben.eu": {netip.MustParseAddr("192.0.2.1")}})
	c, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprintf(c, "CONNECT evil.wohlben.eu:443 HTTP/1.1\r\nHost: evil.wohlben.eu:443\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("CONNECT answered %v, %v", resp, err)
	}

	proxyURL, _ := url.Parse(srv.URL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 5 * time.Second}
	r, err := client.Get("http://evil.wohlben.eu/")
	if err != nil || r.StatusCode != http.StatusForbidden {
		t.Fatalf("absolute-form answered %v, %v", r, err)
	}
	r.Body.Close()

	r, err = http.Get(srv.URL + "/")
	if err != nil || r.StatusCode != http.StatusBadRequest {
		t.Fatalf("origin-form answered %v, %v", r, err)
	}
	r.Body.Close()
}

func TestCloseClosesTrackedConnectionsAndRefusesNewOnes(t *testing.T) {
	p, _, _ := newProxy(t, nil)
	c, err := p.Dial(context.Background(), "tcp", "example.org:80")
	if err != nil {
		t.Fatal(err)
	}
	if p.Open() != 1 {
		t.Fatalf("%d open", p.Open())
	}
	p.Close()
	p.Close()
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("a tracked connection survived Close")
	}
	if _, err := p.Dial(context.Background(), "tcp", "example.org:80"); !errors.Is(err, ErrClosed) {
		t.Fatalf("dial after Close: %v", err)
	}
}

// Package tunnel is the Android app's tunnel core: a userspace WireGuard device (wireguard-go) on
// gVisor's netstack, with the private edge as its one peer, and an HTTP proxy on 127.0.0.1 that
// dials platform names through it. No VpnService and no TUN interface: only traffic the app sends
// to the proxy uses the tunnel.
//
// The package is bound for Android with gomobile (`gomobile bind -javapkg eu.wohlben.qits.tunnel
// ./tunnel`), so its exported surface uses only types gomobile binds: strings, ints, bools, errors,
// pointers to exported structs, and interfaces for callbacks. The package-level functions land in
// the Java class eu.wohlben.qits.tunnel.Tunnel, and because that name is taken the Tunnel struct is
// the Java class Tunnel_.
//
// The app brings the tunnel up when it comes to the foreground and down when it leaves:
//
//	t := tunnel.Start(tunnelJSON, privateKey)   // off the main thread
//	proxy at 127.0.0.1:t.ProxyPort()
//	t.Stop()                                    // idempotent
package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"qits.wohlben.eu/qits-network-access-tunnel-golib/internal/answer"
	"qits.wohlben.eu/qits-network-access-tunnel-golib/internal/proxy"
	"qits.wohlben.eu/qits-network-access-tunnel-golib/internal/tunneldns"
	"qits.wohlben.eu/qits-network-access-tunnel-golib/internal/uapi"
	"qits.wohlben.eu/qits-network-access-tunnel-golib/internal/wgkey"
)

// Tunnel is one running tunnel and its proxy. Start makes it; Stop ends it.
type Tunnel struct {
	device *device.Device
	proxy  *proxy.Proxy
	server *http.Server
	port   int
	served chan struct{}

	mu      sync.Mutex
	stopped bool
}

// Start brings the tunnel up from the network-access tunnel answer (the JSON of
// GET /network-access/api/peers/{peerId}/tunnel: {peerId, tunnelIp, edge: {publicKey,
// publicAddress, listenPort, dnsAddress, tunnelCidr, mtu, domain, routedCidrs}}) and the base64
// X25519 private key, and starts the proxy on 127.0.0.1 at an ephemeral port. It blocks for the
// edge's name resolution when publicAddress is a name, so call it off the main thread.
//
// Every call makes a new tunnel: stop the previous one first. Errors never carry the private key.
func Start(tunnelJSON string, privateKey string) (*Tunnel, error) {
	t, err := answer.Parse([]byte(tunnelJSON))
	if err != nil {
		return nil, err
	}
	private, err := wgkey.ParsePrivate(privateKey)
	if err != nil {
		return nil, err
	}
	return start(t, private, conn.NewDefaultBind())
}

func start(t answer.Tunnel, private wgkey.Private, bind conn.Bind) (*Tunnel, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	endpoint, err := uapi.Endpoint(t.Edge, func(host string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	})
	if err != nil {
		return nil, err
	}
	config, err := uapi.Config(private, t, endpoint)
	if err != nil {
		return nil, err
	}
	address := netip.MustParseAddr(t.TunnelIP)
	dnsAddr := netip.MustParseAddr(t.Edge.DNSAddress)
	tunDev, tnet, err := netstack.CreateNetTUN([]netip.Addr{address}, []netip.Addr{dnsAddr}, t.Edge.MTU)
	if err != nil {
		return nil, fmt.Errorf("create the netstack device: %w", err)
	}
	dev := device.NewDevice(tunDev, bind, &device.Logger{
		Verbosef: device.DiscardLogf,
		Errorf:   func(format string, args ...any) { logf("wireguard: "+format, args...) },
	})
	if err := dev.IpcSet(config); err != nil {
		dev.Close()
		return nil, fmt.Errorf("configure the WireGuard device: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("bring the WireGuard device up: %w", err)
	}

	resolver := &tunneldns.Resolver{
		Server: netip.AddrPortFrom(dnsAddr, 53),
		Dial: func(ctx context.Context, server netip.AddrPort) (net.Conn, error) {
			return tnet.DialUDPAddrPort(netip.AddrPort{}, server)
		},
	}
	direct := &net.Dialer{Timeout: proxy.DialTimeout, KeepAlive: 30 * time.Second}
	p := proxy.New(t.Edge.Domain, t.Allowed(), resolver.LookupA, tnet.DialContext, direct.DialContext, logf)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		dev.Close()
		return nil, fmt.Errorf("listen for the proxy: %w", err)
	}
	tu := &Tunnel{
		device: dev,
		proxy:  p,
		server: &http.Server{Handler: p, ReadHeaderTimeout: 10 * time.Second},
		port:   listener.Addr().(*net.TCPAddr).Port,
		served: make(chan struct{}),
	}
	go func() {
		defer close(tu.served)
		tu.server.Serve(listener)
	}()
	logf("tunnel up: peer %s at %s via %s, mtu %d; proxy on 127.0.0.1:%d; %s resolved through %s",
		t.PeerID, t.TunnelIP, endpoint, t.Edge.MTU, tu.port, t.Edge.Domain, t.Edge.DNSAddress)
	return tu, nil
}

// ProxyPort is the proxy's port on 127.0.0.1: CONNECT for https and wss, absolute-form requests
// for http and ws. It keeps answering the port after Stop, which no longer listens.
func (t *Tunnel) ProxyPort() int { return t.port }

// LastHandshakeUnix is when the tunnel last completed a WireGuard handshake, in Unix seconds: 0
// before the first one, and 0 after Stop. The tunnel sets no keepalive, so an idle tunnel stops
// handshaking; a recent handshake means the edge answered recently, not that it answers now.
func (t *Tunnel) LastHandshakeUnix() int64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.stopped || t.device == nil {
		return 0
	}
	text, err := t.device.IpcGet()
	if err != nil {
		return 0
	}
	at, err := uapi.LastHandshake(text)
	if err != nil || at.IsZero() {
		return 0
	}
	return at.Unix()
}

// Running says whether the tunnel is up: true from Start until Stop.
func (t *Tunnel) Running() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return !t.stopped && t.device != nil
}

// Stop closes the proxy and its port, every connection it dialled or took over, and the device.
// It is idempotent: a second call does nothing and answers nil.
func (t *Tunnel) Stop() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.stopped || t.device == nil {
		return nil // stopped already, or the zero Tunnel gomobile lets Java construct
	}
	t.stopped = true
	err := t.server.Close() // the listener, and every connection not taken over
	<-t.served
	t.proxy.Close() // the CONNECT tunnels, upgraded websockets and every dialled conn
	t.device.Close()
	logf("tunnel down: proxy on 127.0.0.1:%d closed", t.port)
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// KeyPair is an X25519 key pair, base64 as `wg` prints it: the app keeps PrivateKey sealed on the
// phone and sends PublicKey when it enrolls.
type KeyPair struct {
	PrivateKey string
	PublicKey  string
}

// GenerateKeyPair makes a new WireGuard key pair.
func GenerateKeyPair() (*KeyPair, error) {
	private, err := wgkey.Generate()
	if err != nil {
		return nil, err
	}
	public, err := private.Public()
	if err != nil {
		return nil, err
	}
	return &KeyPair{PrivateKey: private.Base64(), PublicKey: public.Base64()}, nil
}

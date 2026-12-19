package tunnel

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/websocket"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"qits.wohlben.eu/qits-network-access-tunnel-golib/internal/answer"
	"qits.wohlben.eu/qits-network-access-tunnel-golib/internal/wgkey"
)

// The in-process peer: a stand-in private edge, a second wireguard-go device on netstack with a
// loopback UDP bind, as wireguard-go's own netstack examples do. It answers DNS for the zone on
// 100.96.0.1:53, serves HTTPS (with a websocket echo at /ws) on the routed address 10.231.0.7:443,
// a raw Upgrade echo on 10.231.0.7:80 and a TCP echo on 10.231.0.7:7, and counts what reaches it.
const (
	zone     = "wohlben.eu"
	phoneIP  = "100.96.0.10"
	edgeIP   = "100.96.0.1"
	routedIP = "10.231.0.7"
)

type peer struct {
	answer    answer.Tunnel
	private   wgkey.Private // the phone's
	https     *httptest.Server
	queries   atomic.Int32 // DNS queries the peer answered
	requests  atomic.Int32 // HTTP requests and TCP echo connections that reached the peer
	localHits atomic.Int32 // connections to the phone-side server that out-of-zone names reach
	local     *httptest.Server
}

// The zone's names as the peer's DNS answers them; evil is an in-zone name whose answer lies
// outside every allowed network, at the phone-side server, so a wrong dial would be seen.
func (p *peer) names() map[string]netip.Addr {
	return map[string]netip.Addr{
		"x." + zone + ".":    netip.MustParseAddr(routedIP),
		"edge." + zone + ".": netip.MustParseAddr(edgeIP),
		"evil." + zone + ".": netip.MustParseAddr("127.0.0.1"),
	}
}

func newPeer(t *testing.T) *peer {
	t.Helper()
	p := &peer{}
	edgeKey, _ := wgkey.Generate()
	edgePublic, _ := edgeKey.Public()
	p.private, _ = wgkey.Generate()
	phonePublic, _ := p.private.Public()

	tunDev, tnet, err := netstack.CreateNetTUN(
		[]netip.Addr{netip.MustParseAddr(edgeIP), netip.MustParseAddr(routedIP)}, nil, 1380)
	if err != nil {
		t.Fatal(err)
	}
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(dev.Close)
	if err := dev.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=0\npublic_key=%s\nallowed_ip=%s/32\n",
		edgeKey.Hex(), phonePublic.Hex(), phoneIP)); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	p.answer = answer.Tunnel{
		PeerID:   "00000000-0000-4000-8000-000000000001",
		TunnelIP: phoneIP,
		Edge: answer.Edge{
			PublicKey: edgePublic.Base64(), PublicAddress: "127.0.0.1", ListenPort: listenPort(t, dev),
			DNSAddress: edgeIP, TunnelCIDR: "100.96.0.0/24", MTU: 1380, Domain: zone,
			RoutedCIDRs: []string{"10.231.0.0/20"},
		},
	}
	if err := p.answer.Validate(); err != nil {
		t.Fatal(err)
	}

	p.serveDNS(t, tnet)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		p.requests.Add(1)
		fmt.Fprintf(w, "hello from the tunnel, %s", r.Host)
	})
	mux.Handle("/ws", websocket.Handler(func(ws *websocket.Conn) {
		p.requests.Add(1)
		io.Copy(ws, ws)
	}))
	p.https = httptest.NewUnstartedServer(mux)
	p.https.Listener.Close()
	p.https.Listener = listen(t, tnet, 443)
	p.https.StartTLS()
	t.Cleanup(p.https.Close)

	plain := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.requests.Add(1)
		if r.Header.Get("Upgrade") != "websocket" {
			fmt.Fprintf(w, "plain hello, %s", r.Host)
			return
		}
		c, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		rw.Flush()
		io.Copy(c, rw)
	})}
	go plain.Serve(listen(t, tnet, 80))
	t.Cleanup(func() { plain.Close() })

	echo := listen(t, tnet, 7)
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			p.requests.Add(1)
			go func() {
				defer c.Close()
				io.Copy(c, c)
			}()
		}
	}()

	p.local = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "hello from outside")
	}))
	p.local.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			p.localHits.Add(1)
		}
	}
	t.Cleanup(p.local.Close)
	return p
}

// json is the tunnel answer as the service sends it.
func (p *peer) json() string {
	return fmt.Sprintf(`{"peerId":%q,"tunnelIp":%q,"edge":{"publicKey":%q,"publicAddress":%q,"listenPort":%d,`+
		`"dnsAddress":%q,"tunnelCidr":%q,"mtu":%d,"domain":%q,"routedCidrs":["10.231.0.0/20"]}}`,
		p.answer.PeerID, p.answer.TunnelIP, p.answer.Edge.PublicKey, p.answer.Edge.PublicAddress,
		p.answer.Edge.ListenPort, p.answer.Edge.DNSAddress, p.answer.Edge.TunnelCIDR, p.answer.Edge.MTU,
		p.answer.Edge.Domain)
}

func (p *peer) localPort() string {
	_, port, _ := net.SplitHostPort(p.local.Listener.Addr().String())
	return port
}

func listen(t *testing.T, tnet *netstack.Net, port uint16) net.Listener {
	t.Helper()
	l, err := tnet.ListenTCPAddrPort(netip.AddrPortFrom(netip.MustParseAddr(routedIP), port))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func listenPort(t *testing.T, dev *device.Device) int {
	t.Helper()
	text, err := dev.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(text, "\n") {
		if v, ok := strings.CutPrefix(line, "listen_port="); ok {
			if port, err := strconv.Atoi(v); err == nil && port > 0 {
				return port
			}
		}
	}
	t.Fatalf("no listen_port in %q", text)
	return 0
}

// serveDNS answers A queries for the zone's names, and NXDOMAIN for everything else, on
// 100.96.0.1:53 inside the peer's netstack.
func (p *peer) serveDNS(t *testing.T, tnet *netstack.Net) {
	t.Helper()
	pc, err := tnet.ListenUDPAddrPort(netip.AddrPortFrom(netip.MustParseAddr(edgeIP), 53))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	names := p.names()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var query dnsmessage.Message
			if err := query.Unpack(buf[:n]); err != nil || len(query.Questions) != 1 {
				continue
			}
			p.queries.Add(1)
			q := query.Questions[0]
			reply := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: query.ID, Response: true, Authoritative: true},
				Questions: query.Questions,
			}
			if a, ok := names[strings.ToLower(q.Name.String())]; ok && q.Type == dnsmessage.TypeA {
				reply.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.AResource{A: a.As4()},
				}}
			} else if !ok {
				reply.RCode = dnsmessage.RCodeNameError
			}
			if packed, err := reply.Pack(); err == nil {
				pc.WriteTo(packed, from)
			}
		}
	}()
}

// countingBind is the phone's bind, counting the datagrams it sends.
type countingBind struct {
	conn.Bind
	sent atomic.Int64
}

func (b *countingBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	b.sent.Add(int64(len(bufs)))
	return b.Bind.Send(bufs, ep)
}

// connect opens a CONNECT tunnel to target through the proxy at port, and answers the status and
// the connection with its reader.
func connect(t *testing.T, port int, target string) (int, net.Conn, *bufio.Reader) {
	t.Helper()
	c, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	reader := bufio.NewReader(c)
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode, c, reader
}

package tunnel

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/websocket"
	"golang.zx2c4.com/wireguard/conn"

	"qits.wohlben.eu/qits-network-access-tunnel-golib/internal/wgkey"
)

// up starts the phone's tunnel against p with a counting bind, stopped at cleanup.
func up(t *testing.T, p *peer) (*Tunnel, *countingBind) {
	t.Helper()
	bind := &countingBind{Bind: conn.NewDefaultBind()}
	tu, err := start(p.answer, p.private, bind)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tu.Stop() })
	return tu, bind
}

// client is an HTTP client through the tunnel's proxy that trusts the peer's test certificate,
// which names example.com.
func client(p *peer, tu *Tunnel) (*http.Client, *http.Transport) {
	roots := x509.NewCertPool()
	roots.AddCert(p.https.Certificate())
	proxyURL, _ := url.Parse("http://127.0.0.1:" + strconv.Itoa(tu.ProxyPort()))
	transport := &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "example.com"},
	}
	return &http.Client{Transport: transport, Timeout: 20 * time.Second}, transport
}

func get(t *testing.T, c *http.Client, target string) (int, string) {
	t.Helper()
	resp, err := c.Get(target)
	if err != nil {
		t.Fatalf("GET %s: %v", target, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

type lines struct {
	mu  sync.Mutex
	all []string
}

func (l *lines) Log(line string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.all = append(l.all, line)
}

func (l *lines) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.all, "\n")
}

// 1. The proxy fetches https://x.<domain>/ through CONNECT: resolved by the peer's DNS through the
// tunnel, dialled through it, TLS end to end. And an absolute-form http:// request is forwarded.
func TestTheProxyFetchesAnInZoneNameThroughTheTunnel(t *testing.T) {
	t.Parallel()
	p := newPeer(t)
	tu, _ := up(t, p)
	c, _ := client(p, tu)
	if status, body := get(t, c, "https://x."+zone+"/"); status != 200 || body != "hello from the tunnel, x."+zone {
		t.Fatalf("https: %d %q", status, body)
	}
	if status, body := get(t, c, "http://x."+zone+"/"); status != 200 || body != "plain hello, x."+zone {
		t.Fatalf("http: %d %q", status, body)
	}
	if p.queries.Load() == 0 {
		t.Fatal("the peer's DNS was never asked")
	}
	if tu.LastHandshakeUnix() == 0 {
		t.Fatal("no handshake recorded after traffic")
	}
	if age := time.Since(time.Unix(tu.LastHandshakeUnix(), 0)); age > time.Minute || age < -time.Minute {
		t.Fatalf("the handshake is %v old", age)
	}
}

// 2. A websocket echoes: wss through CONNECT, and ws as an absolute-form Upgrade.
func TestAWebsocketEchoes(t *testing.T) {
	t.Parallel()
	p := newPeer(t)
	tu, _ := up(t, p)

	status, raw, _ := connect(t, tu.ProxyPort(), "x."+zone+":443")
	if status != 200 {
		t.Fatalf("CONNECT %d", status)
	}
	roots := x509.NewCertPool()
	roots.AddCert(p.https.Certificate())
	tlsConn := tls.Client(raw, &tls.Config{RootCAs: roots, ServerName: "example.com"})
	config, err := websocket.NewConfig("wss://x."+zone+"/ws", "https://x."+zone)
	if err != nil {
		t.Fatal(err)
	}
	ws, err := websocket.NewClient(config, tlsConn)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	ws.SetDeadline(time.Now().Add(20 * time.Second))
	for _, msg := range []string{"ping", strings.Repeat("big ", 4000)} {
		// The echo answers in frames of its own size, so read the stream back, not one message.
		if err := websocket.Message.Send(ws, msg); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(ws, got); err != nil || string(got) != msg {
			t.Fatalf("echoed %d bytes, %v", len(got), err)
		}
	}

	// ws:// goes as an absolute-form request through the proxy, the way OkHttp and WebView send it.
	c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(tu.ProxyPort()))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	fmt.Fprintf(c, "GET http://x.%s/ws HTTP/1.1\r\nHost: x.%s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", zone, zone)
	reader := bufio.NewReader(c)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade answered %v, %v", resp, err)
	}
	io.WriteString(c, "raw echo")
	got := make([]byte, len("raw echo"))
	if _, err := io.ReadFull(reader, got); err != nil || string(got) != "raw echo" {
		t.Fatalf("echoed %q, %v", got, err)
	}
}

// 3. An out-of-zone name is dialled directly and never reaches the peer.
func TestAnOutOfZoneNameIsDialledDirectly(t *testing.T) {
	t.Parallel()
	p := newPeer(t)
	tu, bind := up(t, p)
	c, _ := client(p, tu)
	if status, body := get(t, c, "http://localhost:"+p.localPort()+"/"); status != 200 || body != "hello from outside" {
		t.Fatalf("%d %q", status, body)
	}
	status, raw, reader := connect(t, tu.ProxyPort(), "localhost:"+p.localPort())
	if status != 200 {
		t.Fatalf("CONNECT %d", status)
	}
	fmt.Fprint(raw, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
	resp, err := http.ReadResponse(reader, nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("through CONNECT: %v, %v", resp, err)
	}
	if p.queries.Load() != 0 || p.requests.Load() != 0 {
		t.Fatalf("the peer saw %d queries and %d requests", p.queries.Load(), p.requests.Load())
	}
	if bind.sent.Load() != 0 {
		t.Fatalf("the phone sent %d datagrams to the edge", bind.sent.Load())
	}
}

// 4. An in-zone answer outside the allowed networks is refused, and never dialled.
func TestAnInZoneAnswerOutsideTheNetworksIsRefused(t *testing.T) {
	t.Parallel()
	p := newPeer(t)
	tu, _ := up(t, p)
	status, _, _ := connect(t, tu.ProxyPort(), "evil."+zone+":"+p.localPort())
	if status != http.StatusForbidden {
		t.Fatalf("CONNECT %d, want 403", status)
	}
	c, _ := client(p, tu)
	if status, _ := get(t, c, "http://evil."+zone+":"+p.localPort()+"/"); status != http.StatusForbidden {
		t.Fatalf("absolute-form %d, want 403", status)
	}
	if p.queries.Load() == 0 {
		t.Fatal("the name was not resolved through the tunnel")
	}
	if p.localHits.Load() != 0 {
		t.Fatalf("the refused answer was dialled %d times", p.localHits.Load())
	}
}

// 5. Stop closes live connections and frees the port; it is idempotent.
func TestStopClosesLiveConnectionsAndFreesThePort(t *testing.T) {
	t.Parallel()
	p := newPeer(t)
	tu, _ := up(t, p)
	port := tu.ProxyPort()
	status, raw, reader := connect(t, port, routedIP+":7")
	if status != 200 {
		t.Fatalf("CONNECT %d", status)
	}
	io.WriteString(raw, "alive")
	got := make([]byte, 5)
	raw.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := io.ReadFull(reader, got); err != nil || string(got) != "alive" {
		t.Fatalf("echoed %q, %v", got, err)
	}
	if !tu.Running() {
		t.Fatal("not running before Stop")
	}

	if err := tu.Stop(); err != nil {
		t.Fatal(err)
	}
	raw.SetDeadline(time.Now().Add(5 * time.Second))
	if n, err := reader.Read(got); err == nil {
		t.Fatalf("the live connection still reads (%d bytes) after Stop", n)
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("the live connection was left open by Stop")
	}
	l, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		t.Fatalf("the port is not free after Stop: %v", err)
	}
	l.Close()
	if err := tu.Stop(); err != nil {
		t.Fatalf("a second Stop: %v", err)
	}
	if tu.Running() || tu.LastHandshakeUnix() != 0 || tu.ProxyPort() != port {
		t.Fatalf("after Stop: running %v, handshake %d, port %d", tu.Running(), tu.LastHandshakeUnix(), tu.ProxyPort())
	}
	if tu.proxy.Open() != 0 {
		t.Fatalf("%d connections left open", tu.proxy.Open())
	}
}

// The app's lifecycle: Start from the JSON and the key, Stop, Start again, as focus comes and
// goes; each time through the tunnel. Logging goes to the app's Logger once set, never the key.
func TestTheTunnelComesUpAgainAfterStop(t *testing.T) {
	p := newPeer(t)
	logged := &lines{}
	SetLogger(logged)
	t.Cleanup(func() { SetLogger(nil) })
	for i := range 3 {
		// The edge takes at most one handshake initiation per peer every 20 ms, and the timestamp
		// in it has a resolution of about 16 ms, so a restart within that window is dropped as a
		// replay and waits 5 s for WireGuard's retry. Focus never changes that fast.
		time.Sleep(50 * time.Millisecond)
		tu, err := Start(p.json(), p.private.Base64())
		if err != nil {
			t.Fatal(err)
		}
		c, transport := client(p, tu)
		if status, body := get(t, c, "https://x."+zone+"/"); status != 200 || !strings.HasPrefix(body, "hello from the tunnel") {
			t.Fatalf("round %d: %d %q", i, status, body)
		}
		transport.CloseIdleConnections()
		if err := tu.Stop(); err != nil {
			t.Fatal(err)
		}
		if err := tu.Stop(); err != nil {
			t.Fatal(err)
		}
	}
	text := logged.String()
	if !strings.Contains(text, "tunnel up") || !strings.Contains(text, "tunnel down") ||
		!strings.Contains(text, "CONNECT host=x."+zone+":443 route=tunnel status=200") {
		t.Fatalf("logged %q", text)
	}
	if strings.Contains(text, p.private.Base64()) || strings.Contains(text, p.private.Hex()) {
		t.Fatal("the private key was logged")
	}
}

func TestStartRefusesABadAnswerOrKey(t *testing.T) {
	p := newPeer(t)
	if _, err := Start(`{"peerId":""}`, p.private.Base64()); err == nil || !strings.Contains(err.Error(), "unusable") {
		t.Fatalf("a bad answer: %v", err)
	}
	if _, err := Start("not json", p.private.Base64()); err == nil {
		t.Fatal("not JSON started")
	}
	_, err := Start(p.json(), "c2VjcmV0")
	if err == nil || strings.Contains(err.Error(), "c2VjcmV0") {
		t.Fatalf("a bad key: %v", err)
	}
}

func TestGenerateKeyPair(t *testing.T) {
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	private, err := wgkey.ParsePrivate(kp.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	public, _ := private.Public()
	if public.Base64() != kp.PublicKey {
		t.Fatal("the public key is not the private key's")
	}
	other, _ := GenerateKeyPair()
	if other.PrivateKey == kp.PrivateKey {
		t.Fatal("two key pairs are the same")
	}
}

// 6. No keepalive: after traffic, once WireGuard's passive keepalive (10 s after the last data
// received) has had its chance, the phone sends no datagram in 30 s of idle.
func TestNoKeepaliveIsSentWhileIdle(t *testing.T) {
	t.Parallel()
	p := newPeer(t)
	tu, bind := up(t, p)
	c, transport := client(p, tu)
	if status, _ := get(t, c, "https://x."+zone+"/"); status != 200 {
		t.Fatalf("status %d", status)
	}
	transport.CloseIdleConnections()
	time.Sleep(15 * time.Second)
	before := bind.sent.Load()
	if before == 0 {
		t.Fatal("the phone never sent anything")
	}
	time.Sleep(30 * time.Second)
	if sent := bind.sent.Load() - before; sent != 0 {
		t.Fatalf("the phone sent %d datagrams in 30 s of idle", sent)
	}
}

// gomobile gives Java a constructor for the zero Tunnel; it must answer as a stopped one.
func TestTheZeroTunnelIsStopped(t *testing.T) {
	var tu Tunnel
	if tu.Running() || tu.LastHandshakeUnix() != 0 || tu.ProxyPort() != 0 || tu.Stop() != nil {
		t.Fatal("the zero Tunnel is not a stopped one")
	}
}

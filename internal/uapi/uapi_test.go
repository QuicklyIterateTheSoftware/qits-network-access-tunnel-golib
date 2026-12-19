package uapi

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"qits.wohlben.eu/qits-network-access-tunnel-golib/internal/answer"
	"qits.wohlben.eu/qits-network-access-tunnel-golib/internal/wgkey"
)

func tunnelAnswer() answer.Tunnel {
	return answer.Tunnel{
		PeerID: "p", TunnelIP: "100.96.0.10",
		Edge: answer.Edge{
			PublicKey: "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=", PublicAddress: "edge.example",
			ListenPort: 47812, DNSAddress: "100.96.0.1", TunnelCIDR: "100.96.0.0/24", MTU: 1380,
			Domain: "wohlben.eu", RoutedCIDRs: []string{"10.231.0.0/20", "10.232.0.0/16"},
		},
	}
}

// The phone's device sets no keepalive (qits-2398): the edge never starts a connection, and an app
// in the background must stay silent.
func TestTheConfigSetsNoKeepalive(t *testing.T) {
	private, _ := wgkey.Generate()
	text, err := Config(private, tunnelAnswer(), "46.224.171.33:47812")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(text, "keepalive") {
		t.Fatalf("the config sets a keepalive:\n%s", text)
	}
	want := "private_key=" + private.Hex() + "\nlisten_port=0\nreplace_peers=true\n" +
		"public_key=8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a\n" +
		"endpoint=46.224.171.33:47812\nreplace_allowed_ips=true\nallowed_ip=100.96.0.1/32\n" +
		"allowed_ip=10.231.0.0/20\nallowed_ip=10.232.0.0/16\n"
	if text != want {
		t.Fatalf("config\n%s\nwant\n%s", text, want)
	}
}

func TestTheEndpointResolvesANameToItsFirstIPv4(t *testing.T) {
	edge := tunnelAnswer().Edge
	got, err := Endpoint(edge, func(host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("192.0.2.7")}, nil
	})
	if err != nil || got != "192.0.2.7:47812" {
		t.Fatalf("%q, %v", got, err)
	}
	edge.PublicAddress = "198.51.100.1"
	if got, _ := Endpoint(edge, nil); got != "198.51.100.1:47812" {
		t.Fatalf("literal %q", got)
	}
	edge.PublicAddress = "edge.example"
	if _, err := Endpoint(edge, func(string) ([]netip.Addr, error) { return nil, errors.New("nxdomain") }); err == nil {
		t.Fatal("a failed resolution passed")
	}
	if _, err := Endpoint(edge, func(string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("2001:db8::1")}, nil
	}); err == nil {
		t.Fatal("an IPv6-only edge passed")
	}
}

func TestTheLastHandshakeIsTheNewestPeers(t *testing.T) {
	text := "private_key=00\nlisten_port=1\npublic_key=aa\nlast_handshake_time_sec=0\nlast_handshake_time_nsec=0\n" +
		"public_key=bb\nlast_handshake_time_sec=1700000000\nlast_handshake_time_nsec=5\n" +
		"public_key=cc\nlast_handshake_time_sec=1600000000\nlast_handshake_time_nsec=0\nerrno=0\n"
	got, err := LastHandshake(text)
	if err != nil || !got.Equal(time.Unix(1700000000, 5)) {
		t.Fatalf("%v, %v", got, err)
	}
	if got, _ := LastHandshake("public_key=aa\nlast_handshake_time_sec=0\nlast_handshake_time_nsec=0\n"); !got.IsZero() {
		t.Fatalf("never handshaken: %v", got)
	}
	if _, err := LastHandshake("last_handshake_time_sec=x\n"); err == nil {
		t.Fatal("a bad number passed")
	}
}

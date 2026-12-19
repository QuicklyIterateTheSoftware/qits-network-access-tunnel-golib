// Package answer is the tunnel answer of qits-network-access: the body of
// GET /network-access/api/peers/{peerId}/tunnel, and of the device redeem that enrolls the phone.
//
//	{"peerId": "...", "tunnelIp": "100.96.0.10",
//	 "edge": {"publicKey": "...", "publicAddress": "46.224.171.33", "listenPort": 47812,
//	          "dnsAddress": "100.96.0.1", "tunnelCidr": "100.96.0.0/24", "mtu": 1380,
//	          "domain": "wohlben.eu", "routedCidrs": ["10.231.0.0/20"]}}
//
// routedCidrs (qits-3259) are the networks routed through the edge beyond its DNS address; the
// service leaves the field out while there are none. The answer holds no secret.
//
// It re-implements access-client's internal/tunnel validation, which is internal to its module.
package answer

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"qits.wohlben.eu/qits-network-access-tunnel-golib/internal/wgkey"
)

// MinMTU and MaxMTU bound edge.mtu.
const (
	MinMTU = 576
	MaxMTU = 9000
)

// Edge is what a client needs to reach the private edge.
type Edge struct {
	PublicKey     string   `json:"publicKey"`
	PublicAddress string   `json:"publicAddress"`
	ListenPort    int      `json:"listenPort"`
	DNSAddress    string   `json:"dnsAddress"`
	TunnelCIDR    string   `json:"tunnelCidr"`
	MTU           int      `json:"mtu"`
	Domain        string   `json:"domain"`
	RoutedCIDRs   []string `json:"routedCidrs,omitempty"`
}

// Tunnel is one peer's tunnel parameters.
type Tunnel struct {
	PeerID   string `json:"peerId"`
	TunnelIP string `json:"tunnelIp"`
	Edge     Edge   `json:"edge"`
}

// Parse reads a tunnel answer and validates it. Unknown fields are ignored, so the service may add
// some without breaking a released app.
func Parse(data []byte) (Tunnel, error) {
	var t Tunnel
	if err := json.Unmarshal(data, &t); err != nil {
		return Tunnel{}, fmt.Errorf("the tunnel answer is not JSON: %w", err)
	}
	if err := t.Validate(); err != nil {
		return Tunnel{}, err
	}
	return t, nil
}

// Validate checks every field the core uses: the addresses parse as IPv4, the tunnel address and
// the DNS address lie in the tunnel network, the key is a WireGuard key, the port and MTU are in
// range, and the routed networks are IPv4 networks that overlap neither the tunnel network nor
// each other.
func (t Tunnel) Validate() error {
	var problems []string
	if strings.TrimSpace(t.PeerID) == "" {
		problems = append(problems, "no peerId")
	}
	prefix, err := netip.ParsePrefix(t.Edge.TunnelCIDR)
	if err != nil || !prefix.Addr().Is4() {
		problems = append(problems, fmt.Sprintf("edge.tunnelCidr %q is not an IPv4 CIDR", t.Edge.TunnelCIDR))
		prefix = netip.Prefix{}
	} else {
		prefix = prefix.Masked()
	}
	for _, f := range []struct{ name, value string }{{"tunnelIp", t.TunnelIP}, {"edge.dnsAddress", t.Edge.DNSAddress}} {
		addr, err := netip.ParseAddr(f.value)
		if err != nil || !addr.Is4() {
			problems = append(problems, fmt.Sprintf("%s %q is not an IPv4 address", f.name, f.value))
		} else if prefix.IsValid() && !prefix.Contains(addr) {
			problems = append(problems, fmt.Sprintf("%s %s is outside %s", f.name, f.value, prefix))
		}
	}
	if _, err := wgkey.ParsePublic(t.Edge.PublicKey); err != nil {
		problems = append(problems, "edge."+err.Error())
	}
	if strings.TrimSpace(t.Edge.PublicAddress) == "" {
		problems = append(problems, "no edge.publicAddress")
	}
	if t.Edge.ListenPort < 1 || t.Edge.ListenPort > 65535 {
		problems = append(problems, fmt.Sprintf("edge.listenPort %d is not a port", t.Edge.ListenPort))
	}
	if t.Edge.MTU < MinMTU || t.Edge.MTU > MaxMTU {
		problems = append(problems, fmt.Sprintf("edge.mtu %d is out of range", t.Edge.MTU))
	}
	if strings.TrimSpace(strings.TrimSuffix(t.Edge.Domain, ".")) == "" {
		problems = append(problems, "no edge.domain")
	}
	var routed []netip.Prefix
	for _, cidr := range t.Edge.RoutedCIDRs {
		p, err := netip.ParsePrefix(cidr)
		switch {
		case err != nil || !p.Addr().Is4() || p != p.Masked() || p.Bits() < 8:
			problems = append(problems, fmt.Sprintf("edge.routedCidrs %q is not an IPv4 network (/8 to /32)", cidr))
		case prefix.IsValid() && p.Overlaps(prefix):
			problems = append(problems, fmt.Sprintf("edge.routedCidrs %s overlaps the tunnel network %s", p, prefix))
		default:
			for _, other := range routed {
				if p.Overlaps(other) {
					problems = append(problems, fmt.Sprintf("edge.routedCidrs %s overlaps %s", p, other))
				}
			}
			routed = append(routed, p)
		}
	}
	if len(problems) > 0 {
		return errors.New("the tunnel answer is unusable: " + strings.Join(problems, "; "))
	}
	return nil
}

// Allowed are the networks an in-zone answer may lie in to be dialled through the tunnel: the
// tunnel network, then each routed network. Call it on a validated tunnel only.
func (t Tunnel) Allowed() []netip.Prefix {
	allowed := []netip.Prefix{netip.MustParsePrefix(t.Edge.TunnelCIDR).Masked()}
	for _, cidr := range t.Edge.RoutedCIDRs {
		allowed = append(allowed, netip.MustParsePrefix(cidr))
	}
	return allowed
}

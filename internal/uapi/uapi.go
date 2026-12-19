// Package uapi renders the WireGuard UAPI text (wireguard-go's Device.IpcSet) for the phone's
// tunnel, and reads the last handshake back out of Device.IpcGet.
//
// The phone's device has the private edge as its one peer, allowed the edge's DNS address as a /32
// and each network the edge routes. It sets no persistent keepalive: the private edge never starts
// a connection to a peer (qits-2398), and a phone in the background must stay silent. That is the
// one difference from access-client's wgipc.Config, which sets 25 s for the companion.
package uapi

import (
	"bufio"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"qits.wohlben.eu/qits-network-access-tunnel-golib/internal/answer"
	"qits.wohlben.eu/qits-network-access-tunnel-golib/internal/wgkey"
)

// Resolver looks a host up: net.DefaultResolver's LookupNetIP in production, a fake in tests.
type Resolver func(host string) ([]netip.Addr, error)

// Endpoint is the edge's publicAddress and listenPort as the UAPI takes them, an IP and a port: a
// host name is resolved, and its first IPv4 address wins.
func Endpoint(edge answer.Edge, resolve Resolver) (string, error) {
	port := strconv.Itoa(edge.ListenPort)
	if addr, err := netip.ParseAddr(edge.PublicAddress); err == nil {
		return net.JoinHostPort(addr.Unmap().String(), port), nil
	}
	addrs, err := resolve(edge.PublicAddress)
	if err != nil {
		return "", fmt.Errorf("resolve the edge %s: %w", edge.PublicAddress, err)
	}
	for _, addr := range addrs {
		if addr.Is4() || addr.Is4In6() {
			return net.JoinHostPort(addr.Unmap().String(), port), nil
		}
	}
	return "", fmt.Errorf("the edge %s has no IPv4 address", edge.PublicAddress)
}

// Config is the IpcSet text: the device key, then the edge as the only peer, with no
// persistent_keepalive_interval line. t must be validated.
func Config(private wgkey.Private, t answer.Tunnel, endpoint string) (string, error) {
	edge, err := wgkey.ParsePublic(t.Edge.PublicKey)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", private.Hex())
	b.WriteString("listen_port=0\n")
	b.WriteString("replace_peers=true\n")
	fmt.Fprintf(&b, "public_key=%s\n", edge.Hex())
	fmt.Fprintf(&b, "endpoint=%s\n", endpoint)
	b.WriteString("replace_allowed_ips=true\n")
	fmt.Fprintf(&b, "allowed_ip=%s/32\n", t.Edge.DNSAddress)
	for _, cidr := range t.Edge.RoutedCIDRs {
		fmt.Fprintf(&b, "allowed_ip=%s\n", cidr)
	}
	return b.String(), nil
}

// LastHandshake reads the newest completed handshake out of the text Device.IpcGet answers: the
// largest last_handshake_time_sec/last_handshake_time_nsec pair of any peer. A peer that never
// completed a handshake reports 0/0, and so does a device with no peer; both answer the zero time.
func LastHandshake(ipc string) (time.Time, error) {
	var newest time.Time
	var sec, nsec int64
	var seen bool
	flush := func() {
		if seen && (sec != 0 || nsec != 0) {
			if at := time.Unix(sec, nsec); at.After(newest) {
				newest = at
			}
		}
		sec, nsec, seen = 0, 0, false
	}
	scanner := bufio.NewScanner(strings.NewReader(ipc))
	for scanner.Scan() {
		key, value, ok := strings.Cut(scanner.Text(), "=")
		if !ok {
			continue
		}
		switch key {
		case "public_key":
			flush() // a new peer starts
		case "last_handshake_time_sec", "last_handshake_time_nsec":
			n, err := strconv.ParseInt(value, 10, 64)
			if err != nil {
				return time.Time{}, fmt.Errorf("%s=%q is not a number", key, value)
			}
			if key == "last_handshake_time_sec" {
				sec = n
			} else {
				nsec = n
			}
			seen = true
		}
	}
	if err := scanner.Err(); err != nil {
		return time.Time{}, err
	}
	flush()
	return newest, nil
}

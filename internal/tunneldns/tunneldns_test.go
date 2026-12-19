package tunneldns

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// server answers A queries on loopback UDP: drop says how many queries to ignore first, names
// what to answer (a missing name is NXDOMAIN).
func server(t *testing.T, drop int32, names map[string]netip.Addr) (netip.AddrPort, *atomic.Int32) {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	var seen atomic.Int32
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if seen.Add(1) <= drop {
				continue
			}
			var q dnsmessage.Message
			if q.Unpack(buf[:n]) != nil || len(q.Questions) != 1 {
				continue
			}
			reply := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true}, Questions: q.Questions}
			if a, ok := names[q.Questions[0].Name.String()]; ok {
				reply.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 5},
					Body:   &dnsmessage.AResource{A: a.As4()},
				}}
			} else {
				reply.RCode = dnsmessage.RCodeNameError
			}
			// A stray answer with another id first: the resolver must skip it.
			stray := reply
			stray.ID++
			if b, err := stray.Pack(); err == nil {
				pc.WriteTo(b, from)
			}
			if b, err := reply.Pack(); err == nil {
				pc.WriteTo(b, from)
			}
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).AddrPort(), &seen
}

func resolver(at netip.AddrPort) *Resolver {
	return &Resolver{
		Server:  at,
		Timeout: 200 * time.Millisecond,
		Dial: func(ctx context.Context, server netip.AddrPort) (net.Conn, error) {
			return net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(server))
		},
	}
}

func TestAnInZoneNameResolves(t *testing.T) {
	at, _ := server(t, 0, map[string]netip.Addr{"x.qits.wohlben.eu.": netip.MustParseAddr("100.96.0.1")})
	got, err := resolver(at).LookupA(context.Background(), "x.qits.wohlben.eu")
	if err != nil || len(got) != 1 || got[0] != netip.MustParseAddr("100.96.0.1") {
		t.Fatalf("%v, %v", got, err)
	}
}

// One lost query is retried once after the timeout; two are the end.
func TestALostQueryIsRetriedOnce(t *testing.T) {
	at, seen := server(t, 1, map[string]netip.Addr{"x.wohlben.eu.": netip.MustParseAddr("100.96.0.1")})
	if got, err := resolver(at).LookupA(context.Background(), "x.wohlben.eu."); err != nil || len(got) != 1 {
		t.Fatalf("%v, %v", got, err)
	}
	if seen.Load() != 2 {
		t.Fatalf("%d queries, want 2", seen.Load())
	}

	at, seen = server(t, 2, map[string]netip.Addr{"x.wohlben.eu.": netip.MustParseAddr("100.96.0.1")})
	_, err := resolver(at).LookupA(context.Background(), "x.wohlben.eu")
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("two lost queries answered %v", err)
	}
	if seen.Load() != 2 {
		t.Fatalf("%d queries, want 2", seen.Load())
	}
}

func TestANegativeAnswerIsFinal(t *testing.T) {
	at, seen := server(t, 0, nil)
	_, err := resolver(at).LookupA(context.Background(), "missing.wohlben.eu")
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("%v", err)
	}
	if seen.Load() != 1 {
		t.Fatalf("%d queries, want 1", seen.Load())
	}
}

func TestTheDefaultsAreTheDossiers(t *testing.T) {
	if Timeout != 2500*time.Millisecond || Attempts != 2 {
		t.Fatalf("timeout %v, attempts %d", Timeout, Attempts)
	}
}

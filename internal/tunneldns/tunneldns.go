// Package tunneldns resolves in-zone names by DNS over the tunnel: an A query over UDP to the
// edge's dnsAddress:53, which is qits-dns's tunnel view reached through qits-gateway. Each attempt
// waits Timeout (2.5 s); a timed-out attempt is retried once, from a new source port and with a
// new query id. A negative answer (NXDOMAIN, or no A record) is final and not retried.
package tunneldns

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Timeout is how long one attempt waits for its answer.
const Timeout = 2500 * time.Millisecond

// Attempts is the first try and its one retry.
const Attempts = 2

// Dial opens a UDP conversation with the server: the netstack's DialUDPAddrPort in production,
// a loopback socket in tests.
type Dial func(ctx context.Context, server netip.AddrPort) (net.Conn, error)

// ErrNotFound is a final negative answer: the name does not exist, or has no A record.
var ErrNotFound = errors.New("no such host")

// Resolver asks one DNS server for A records.
type Resolver struct {
	Server   netip.AddrPort
	Dial     Dial
	Timeout  time.Duration // zero means Timeout
	Attempts int           // zero means Attempts
}

// LookupA answers host's IPv4 addresses.
func (r *Resolver) LookupA(ctx context.Context, host string) ([]netip.Addr, error) {
	fqdn := strings.TrimSuffix(host, ".") + "."
	name, err := dnsmessage.NewName(fqdn)
	if err != nil {
		return nil, fmt.Errorf("%q is not a DNS name: %w", host, err)
	}
	timeout, attempts := r.Timeout, r.Attempts
	if timeout <= 0 {
		timeout = Timeout
	}
	if attempts <= 0 {
		attempts = Attempts
	}
	var last error
	for i := 0; i < attempts; i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		addrs, err := r.exchange(ctx, name, timeout)
		if err == nil {
			return addrs, nil
		}
		last = err
		var ne net.Error
		if !(errors.As(err, &ne) && ne.Timeout()) {
			break // only a timeout is worth the retry
		}
	}
	return nil, fmt.Errorf("resolve %s through %s: %w", host, r.Server, last)
}

func (r *Resolver) exchange(ctx context.Context, name dnsmessage.Name, timeout time.Duration) ([]netip.Addr, error) {
	var idb [2]byte
	if _, err := rand.Read(idb[:]); err != nil {
		return nil, err
	}
	id := binary.BigEndian.Uint16(idb[:])
	q := dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	query, err := (&dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{q},
	}).Pack()
	if err != nil {
		return nil, err
	}

	c, err := r.Dial(ctx, r.Server)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	c.SetDeadline(deadline)
	// A cancelled context ends the read at once rather than at the deadline.
	stop := context.AfterFunc(ctx, func() { c.SetDeadline(time.Unix(1, 0)) })
	defer stop()

	if _, err := c.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 1500)
	for {
		n, err := c.Read(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, err
		}
		var m dnsmessage.Message
		if err := m.Unpack(buf[:n]); err != nil || !m.Response || m.ID != id ||
			len(m.Questions) != 1 || !strings.EqualFold(m.Questions[0].Name.String(), name.String()) ||
			m.Questions[0].Type != q.Type {
			continue // not the answer to this query; keep waiting until the deadline
		}
		switch m.RCode {
		case dnsmessage.RCodeSuccess:
		case dnsmessage.RCodeNameError:
			return nil, ErrNotFound
		default:
			return nil, fmt.Errorf("the server answered %s", m.RCode)
		}
		if m.Truncated {
			return nil, errors.New("the answer is truncated")
		}
		var addrs []netip.Addr
		for _, a := range m.Answers {
			if body, ok := a.Body.(*dnsmessage.AResource); ok {
				addrs = append(addrs, netip.AddrFrom4(body.A))
			}
		}
		if len(addrs) == 0 {
			return nil, ErrNotFound
		}
		return addrs, nil
	}
}

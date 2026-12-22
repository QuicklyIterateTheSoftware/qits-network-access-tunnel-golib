package proxy

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// through is a proxy whose every name leads to h, and a client that uses it. wrap, when set,
// changes each request before the proxy gets it.
func through(t *testing.T, h http.HandlerFunc, wrap func(*http.Request)) (*httptest.Server, *http.Client) {
	t.Helper()
	upstream := httptest.NewServer(h)
	t.Cleanup(upstream.Close)
	p, rec, _ := newProxy(t, nil)
	rec.target = upstream.Listener.Addr().String()
	p.logf = func(format string, args ...any) {
		if line := fmt.Sprintf(format, args...); strings.Contains(line, "full duplex") {
			t.Error(line)
		}
	}
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if wrap != nil {
			wrap(r)
		}
		p.ServeHTTP(w, r)
	}))
	t.Cleanup(front.Close)
	proxyURL, _ := url.Parse(front.URL)
	transport := &http.Transport{Proxy: http.ProxyURL(proxyURL)}
	t.Cleanup(transport.CloseIdleConnections)
	return front, &http.Client{Transport: transport, Timeout: 20 * time.Second}
}

// lateEnd is a request body whose end is read late: every read after the first waits for
// release. The transport asks for the end once it has sent the declared length, so the upstream
// can answer before that read.
type lateEnd struct {
	io.ReadCloser
	first   bool
	release chan struct{} // closed once the caller has the answer's head
	ended   chan struct{} // closed once the end was read
	once    sync.Once
}

func (b *lateEnd) Read(p []byte) (int, error) {
	if !b.first {
		b.first = true
		return b.ReadCloser.Read(p)
	}
	select {
	case <-b.release:
	case <-time.After(5 * time.Second):
	}
	n, err := b.ReadCloser.Read(p)
	b.once.Do(func() { close(b.ended) })
	return n, err
}

// The server must not close the request body when the answer starts: the transport may still be
// reading its end, and a failed read closes the upstream connection under the answer (qits-4371).
func TestAnAnswerOutlivesTheRequestBody(t *testing.T) {
	half := strings.Repeat("x", 100_000)
	release, ended := make(chan struct{}), make(chan struct{})
	_, client := through(t, func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		io.WriteString(w, half)
		http.NewResponseController(w).Flush()
		select {
		case <-ended:
		case <-time.After(5 * time.Second):
		}
		time.Sleep(50 * time.Millisecond) // time for a failed read to close the connection
		io.WriteString(w, half)
	}, func(r *http.Request) {
		r.Body = &lateEnd{ReadCloser: r.Body, release: release, ended: ended}
	})
	res, err := client.Post("http://example.org/", "text/plain", strings.NewReader("body"))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	close(release)
	raw, err := io.ReadAll(res.Body)
	if err != nil || res.StatusCode != 200 || len(raw) != 2*len(half) {
		t.Fatal(res.StatusCode, len(raw), err)
	}
}

// A large answer arrives whole every time, also when the upstream hangs up right after its last
// byte and the caller reads slowly.
func TestALargeAnswerManyTimes(t *testing.T) {
	big := strings.Repeat("0123456789", 30_000)
	_, client := through(t, func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		if r.URL.Query().Has("close") {
			w.Header().Set("Connection", "close")
		}
		if r.URL.Query().Has("length") {
			w.Header().Set("Content-Length", fmt.Sprint(len(big)))
		}
		io.WriteString(w, big)
	}, nil)
	for i := range 200 {
		query := []string{"", "?close", "?length", "?close&length"}[i%4]
		res, err := client.Post("http://example.org/"+query, "text/plain", strings.NewReader("body"))
		if err != nil {
			t.Fatal(i, query, err)
		}
		if i%20 < 4 {
			time.Sleep(20 * time.Millisecond) // the upstream is done, or stands on a full buffer
		}
		raw, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil || res.StatusCode != 200 || string(raw) != big {
			t.Fatal(i, query, res.StatusCode, len(raw), err)
		}
	}
}

// An upstream that dies inside its answer gives the caller an error, never a clean end.
func TestACutAnswerIsAnError(t *testing.T) {
	part := strings.Repeat("x", 100_000)
	_, client := through(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Has("length") {
			w.Header().Set("Content-Length", fmt.Sprint(2*len(part)))
		}
		io.WriteString(w, part)
		http.NewResponseController(w).Flush()
		panic(http.ErrAbortHandler)
	}, nil)
	for _, query := range []string{"", "?length"} {
		res, err := client.Get("http://example.org/" + query)
		if err != nil {
			t.Fatal(query, err)
		}
		raw, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err == nil || len(raw) > len(part) {
			t.Error(query, res.StatusCode, len(raw), err)
		}
	}
}

// A caller that sends its whole body before it reads gets the whole answer, though the upstream
// answers without reading that body, and its connection serves the next request.
func TestACallerThatSendsItsWholeBodyFirst(t *testing.T) {
	const size = 16 << 20
	front, _ := through(t, func(w http.ResponseWriter, r *http.Request) {
		http.NewResponseController(w).EnableFullDuplex() // leaves the body unread
		w.Write(make([]byte, size))
	}, nil)
	c, err := net.Dial("tcp", front.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	in, body := bufio.NewReader(c), strings.Repeat("b", 200_000)
	for i := range 3 {
		fmt.Fprintf(c, "POST http://example.org/ HTTP/1.1\r\nHost: example.org\r\nContent-Length: %d\r\n\r\n", len(body))
		for sent := 0; sent < len(body); sent += 20_000 { // slowly: the answer starts before the end
			if _, err := io.WriteString(c, body[sent:sent+20_000]); err != nil {
				t.Fatal(i, sent, err)
			}
			time.Sleep(5 * time.Millisecond)
		}
		res, err := http.ReadResponse(in, nil)
		if err != nil {
			t.Fatal(i, err)
		}
		n, err := io.Copy(io.Discard, res.Body)
		if err != nil || res.StatusCode != 200 || n != size {
			t.Fatal(i, res.StatusCode, n, err)
		}
	}
}

// An upgraded connection carries bytes both ways.
func TestAnUpgradePassesThrough(t *testing.T) {
	front, _ := through(t, func(w http.ResponseWriter, r *http.Request) {
		c, buffered, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
		io.Copy(c, buffered)
	}, nil)
	c, err := net.Dial("tcp", front.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, "GET http://example.org/ HTTP/1.1\r\nHost: example.org\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
	in := bufio.NewReader(c)
	res, err := http.ReadResponse(in, nil)
	if err != nil || res.StatusCode != http.StatusSwitchingProtocols {
		t.Fatal(res, err)
	}
	for _, line := range []string{"one\n", "two\n"} {
		io.WriteString(c, line)
		if got, err := in.ReadString('\n'); got != line {
			t.Fatalf("%q, %v", got, err)
		}
	}
}

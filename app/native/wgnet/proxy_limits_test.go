package wgnet

import (
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func limitsProxy(t *testing.T) (*Proxy, string) {
	t.Helper()
	c, _ := parse(t, baseConfig(t))
	p, err := NewProxy(c, &fakeDialer{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	good := "CONNECT relay.test:443 HTTP/1.1\r\nHost: relay.test:443\r\nProxy-Authorization: Basic " +
		base64.StdEncoding.EncodeToString([]byte("z:"+p.Token())) + "\r\n\r\n"
	return p, good
}

func dialProxy(t *testing.T, p *Proxy) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", p.Port()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// Idle connections that never send a request do not stop Z's own CONNECT,
// and only a bounded number of them are kept open.
func TestIdleConnectionsDoNotBlockTheTunnel(t *testing.T) {
	p, good := limitsProxy(t)
	for i := 0; i < maxConns+maxPending+8; i++ {
		dialProxy(t, p)
	}
	time.Sleep(50 * time.Millisecond)
	if n := p.pendingCount(); n > maxPending {
		t.Fatalf("pending connections not bounded: %d", n)
	}
	code, conn, br := roundTrip(t, p, good)
	defer conn.Close()
	if code != 200 {
		t.Fatalf("CONNECT with idle connections open: %d", code)
	}
	io.WriteString(conn, "ping\n")
	if line, _ := br.ReadString('\n'); line != "ping\n" {
		t.Fatalf("pipe: %q", line)
	}
}

// A connection that does not finish its request in time is closed.
func TestSlowRequestIsClosed(t *testing.T) {
	p, _ := limitsProxy(t)
	c := dialProxy(t, p)
	io.WriteString(c, "CONNECT relay.test:443 HTTP/1.1\r\n")
	c.SetReadDeadline(time.Now().Add(requestTimeout + 2*time.Second))
	start := time.Now()
	io.ReadAll(c) // a 400 and then EOF
	if d := time.Since(start); d > requestTimeout+time.Second {
		t.Fatalf("slow request held for %v", d)
	}
	time.Sleep(20 * time.Millisecond)
	if n := p.pendingCount(); n != 0 {
		t.Fatalf("closed connection still pending: %d", n)
	}
}

// Requests larger than the limit are refused without waiting.
func TestOversizedRequestIsRefused(t *testing.T) {
	p, _ := limitsProxy(t)
	c := dialProxy(t, p)
	go io.WriteString(c, "CONNECT relay.test:443 HTTP/1.1\r\nX: "+strings.Repeat("a", 2*maxRequestBytes)+"\r\n\r\n")
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	b, _ := io.ReadAll(c)
	if !strings.HasPrefix(string(b), "HTTP/1.1 400") {
		t.Fatalf("oversized request: %q", b)
	}
}

// Tunnel slots go to authenticated connections only: with idle connections
// open, all maxConns tunnels still come up, and the next one is refused
// with 503 rather than left waiting.
func TestTunnelSlotsAreForAuthenticatedConnections(t *testing.T) {
	p, good := limitsProxy(t)
	for i := 0; i < maxPending; i++ {
		dialProxy(t, p)
	}
	var open []net.Conn
	defer func() {
		for _, c := range open {
			c.Close()
		}
	}()
	for i := 0; i < maxConns; i++ {
		code, conn, _ := roundTrip(t, p, good)
		open = append(open, conn)
		if code != 200 {
			t.Fatalf("tunnel %d: %d", i, code)
		}
	}
	code, conn, _ := roundTrip(t, p, good)
	conn.Close()
	if code != 503 {
		t.Fatalf("tunnel beyond the limit: %d", code)
	}
	open[0].Close()
	open = open[1:]
	deadline := time.Now().Add(2 * time.Second)
	for {
		code, conn, _ := roundTrip(t, p, good)
		open = append(open, conn)
		if code == 200 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("slot not released after close: %d", code)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Under heavy connect churn from other local clients (connect and close at
// once, connect and send nothing, connect and send part of a request), every
// authenticated CONNECT still gets through.
func TestConnectChurnDoesNotDropTheTunnel(t *testing.T) {
	for _, workers := range []int{64, 256} {
		t.Run(fmt.Sprint(workers), func(t *testing.T) {
			p, good := limitsProxy(t)
			addr := fmt.Sprintf("127.0.0.1:%d", p.Port())
			var stop atomic.Bool
			var wg sync.WaitGroup
			for i := 0; i < workers; i++ {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					for !stop.Load() {
						c, err := net.DialTimeout("tcp", addr, time.Second)
						if err != nil {
							continue
						}
						switch i % 3 {
						case 0:
						case 1:
							time.Sleep(300 * time.Millisecond)
						case 2:
							io.WriteString(c, "CONNECT relay.test:443 HTTP/1.1\r\n")
							time.Sleep(300 * time.Millisecond)
						}
						c.Close()
					}
				}(i)
			}
			defer func() {
				stop.Store(true)
				wg.Wait()
			}()
			time.Sleep(200 * time.Millisecond)
			const tries = 100
			failed := 0
			var slowest time.Duration
			for i := 0; i < tries; i++ {
				start := time.Now()
				c, err := net.DialTimeout("tcp", addr, 5*time.Second)
				if err != nil {
					failed++
					continue
				}
				c.SetDeadline(time.Now().Add(10 * time.Second))
				io.WriteString(c, good)
				buf := make([]byte, 12)
				if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "HTTP/1.1 200" {
					failed++
				}
				if d := time.Since(start); d > slowest {
					slowest = d
				}
				c.Close()
			}
			t.Logf("%d workers: %d/%d failed, slowest %v", workers, failed, tries, slowest)
			if failed != 0 {
				t.Fatalf("%d of %d tunnels failed under churn", failed, tries)
			}
		})
	}
}

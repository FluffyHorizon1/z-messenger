package wgnet

import (
	"io"
	"net"
	"testing"
	"time"
)

// closedWithin reports whether c is closed by the proxy within d.
func closedWithin(c net.Conn, d time.Duration) bool {
	c.SetReadDeadline(time.Now().Add(d))
	_, err := io.ReadAll(c)
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return false
	}
	return true
}

// With the waiting connections at their bound and no new connection
// arriving, none of them is closed early to make room: each keeps its own
// request deadline.
func TestFullPendingSetIsNotEvictedWithoutANewConnection(t *testing.T) {
	p, _ := limitsProxy(t)
	var cs []net.Conn
	for i := 0; i < maxPending; i++ {
		cs = append(cs, dialProxy(t, p))
	}
	deadline := time.Now().Add(2 * time.Second)
	for p.pendingCount() < maxPending && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if n := p.pendingCount(); n != maxPending {
		t.Fatalf("pending: %d", n)
	}
	// Older than minPendingAge, younger than requestTimeout.
	time.Sleep(minPendingAge + 200*time.Millisecond)
	if closedWithin(cs[0], 50*time.Millisecond) {
		t.Fatal("oldest waiting connection closed although no new connection arrived")
	}
	if n := p.pendingCount(); n != maxPending {
		t.Fatalf("pending after waiting: %d", n)
	}
}

// A new connection that arrives while the waiting set is full and its
// oldest member is old enough takes that member's place, and the bound
// still holds.
func TestNewConnectionEvictsTheOldestPending(t *testing.T) {
	p, _ := limitsProxy(t)
	var cs []net.Conn
	for i := 0; i < maxPending; i++ {
		cs = append(cs, dialProxy(t, p))
	}
	deadline := time.Now().Add(2 * time.Second)
	for p.pendingCount() < maxPending && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(minPendingAge + 100*time.Millisecond)
	dialProxy(t, p)
	if !closedWithin(cs[0], time.Second) {
		t.Fatal("oldest waiting connection not closed for the new one")
	}
	time.Sleep(20 * time.Millisecond)
	if n := p.pendingCount(); n > maxPending {
		t.Fatalf("pending connections not bounded: %d", n)
	}
}

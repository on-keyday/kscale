package server

import (
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

// holdConns adds to l one connection of host for each time given, in that order, and closes
// all of them at the end.
func holdConns(t *testing.T, l *listener, host netip.Prefix, when ...time.Time) []net.Conn {
	t.Helper()
	var out []net.Conn
	for _, w := range when {
		c, peer := net.Pipe()
		t.Cleanup(func() { c.Close(); peer.Close() })
		l.conns[c] = &connInfo{host: host, used: w}
		out = append(out, c)
	}
	return out
}

// The connection that has to go is that of the host with the most connections, of those the
// one that has gone longest without a query: a host that keeps connections open cannot hold
// the others out, however idle one of its connections is beside a busy host's.
func TestMakeRoomFromTheHostWithTheMost(t *testing.T) {
	quiet := netip.MustParsePrefix("192.0.2.1/32")   // one connection, the longest idle of all
	busy := netip.MustParsePrefix("198.51.100.7/32") // three of them
	l := &listener{conns: map[net.Conn]*connInfo{}}
	now := time.Now()
	one := holdConns(t, l, quiet, now.Add(-10*time.Minute))[0]
	many := holdConns(t, l, busy, now.Add(-4*time.Minute), now.Add(-3*time.Minute), now.Add(-2*time.Minute))

	l.mu.Lock()
	room := l.makeRoomLocked(0) // a host with no connection yet asks for one
	l.mu.Unlock()

	if !room {
		t.Fatal("no room was made although one host has three connections")
	}
	if _, ok := l.conns[one]; !ok {
		t.Error("the one connection of a host that has few was closed for being the oldest of all")
	}
	if _, ok := l.conns[many[0]]; ok {
		t.Error("the connection that had gone longest without a query of the host with the most is open")
	}
	many[0].SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	if _, err := many[0].Read(make([]byte, 1)); err != io.ErrClosedPipe {
		t.Errorf("the connection that was dropped: %v, want it closed already", err)
	}
	for _, c := range many[1:] {
		if _, ok := l.conns[c]; !ok {
			t.Error("a connection that was not the one to go was closed")
		}
	}
	if n := len(l.conns); n != 3 {
		t.Errorf("%d connections are left, want 3", n)
	}

	// Nobody makes room for a host that has as many connections as any other.
	l.mu.Lock()
	room = l.makeRoomLocked(len(many) - 1)
	l.mu.Unlock()
	if room {
		t.Error("room was made although no host has more connections than the one that asks")
	}
	if n := len(l.conns); n != 3 {
		t.Errorf("%d connections are left, want the 3 that were there", n)
	}
}

// The rate of UDP queries is counted for each network on its own: a network flooded with
// queries of somebody else's address spends its own share and not that of another network.
func TestRateLimiterCountsEachNetworkApart(t *testing.T) {
	const perSecond = 5
	r := newRateLimiter(perSecond)
	now := time.Unix(1765000000, 0).UTC() // the one second the queries are counted in

	for i := range perSecond {
		if r.over(netip.MustParseAddr(fmt.Sprintf("198.51.100.%d", 10+i)), now) {
			t.Fatalf("the %dth query from 198.51.100.0/24 was told to ask over TCP", i+1)
		}
	}
	if !r.over(netip.MustParseAddr("198.51.100.99"), now) {
		t.Error("the sixth query from 198.51.100.0/24 in one second was answered in full")
	}

	// The eight addresses are of eight different /64s. One that shares a slot with
	// 198.51.100.0/24 has its share spent already, so not every one of them is asked for.
	under := 0
	for i := range 8 {
		if !r.over(netip.MustParseAddr(fmt.Sprintf("2001:db8:0:%d::1", i+1)), now) {
			under++
		}
	}
	if under == 0 {
		t.Error("no IPv6 /64 was under its rate after 198.51.100.0/24 was flooded")
	}
}

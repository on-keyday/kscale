package speaker

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/on-keyday/kscale/bgp/wire"
)

// forwarding is a ForwardingState the test sets.
type forwarding struct{ kept atomic.Bool }

func (f *forwarding) ForwardingPreserved() bool { return f.kept.Load() }

// startHelper runs a Receiver that helps a peer's graceful restart.
func startHelper(t *testing.T, stalePath time.Duration) (*Receiver, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := NewReceiver(ReceiverConfig{LocalAS: 64496, RouterID: netip.MustParseAddr("198.51.100.1"), HoldTime: 9,
		Logger: quiet(), GracefulRestart: true, StalePathTime: stalePath})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Serve(ctx, ln) }()
	t.Cleanup(func() { cancel(); <-done })
	return r, ln.Addr().String()
}

// runSpeaker runs a Speaker with router ID nh1 against peer; stop ends Run
// with cause (nil: a plain cancel, which sends Cease) and waits for it.
func runSpeaker(t *testing.T, peer string, restartTime uint16, fw ForwardingState) (sp *Speaker, stop func(cause error)) {
	t.Helper()
	sp = New(Config{Peer: peer, LocalAS: 64497, PeerAS: 64496, RouterID: nh1, HoldTime: 9, RetryMin: 50 * time.Millisecond,
		Logger: quiet(), GracefulRestart: GracefulRestart{RestartTime: restartTime, Forwarding: fw}})
	ctx, cancel := context.WithCancelCause(context.Background())
	ran := make(chan struct{})
	go func() { defer close(ran); sp.Run(ctx) }()
	var stopped atomic.Bool
	stop = func(cause error) {
		if stopped.Swap(true) {
			return
		}
		cancel(cause)
		<-ran
	}
	t.Cleanup(func() { stop(nil) })
	return sp, stop
}

func routes(ps ...netip.Prefix) []Route {
	var out []Route
	for _, p := range ps {
		out = append(out, Route{Prefix: p, NextHop: nh1})
	}
	return out
}

// staleOf reports, per prefix the receiver holds, whether its one path is
// stale.
func staleOf(t *testing.T, r *Receiver) map[netip.Prefix]bool {
	t.Helper()
	out := map[netip.Prefix]bool{}
	for _, p := range r.Prefixes() {
		paths := r.Paths(p)
		if len(paths) != 1 {
			t.Fatalf("%v: %d paths, want 1", p, len(paths))
		}
		out[p] = paths[0].Stale
	}
	return out
}

func sameStale(got map[netip.Prefix]bool, want map[netip.Prefix]bool) bool {
	if len(got) != len(want) {
		return false
	}
	for p, s := range want {
		if g, ok := got[p]; !ok || g != s {
			return false
		}
	}
	return true
}

// TestGracefulRestartKeepsRoutesUntilEndOfRIB: a speaker that leaves for a
// restart (ErrRestart) closes without a NOTIFICATION; the helper keeps its
// routes, stale, while it is away. The restarted speaker (forwarding kept: F
// bit) announces part of its set with End-of-RIB held: the re-announced route
// is fresh, the other stays stale and still forwarded over. End-of-RIB then
// leaves only what the new session announced.
func TestGracefulRestartKeepsRoutesUntilEndOfRIB(t *testing.T) {
	r, peer := startHelper(t, time.Minute)
	fw := &forwarding{}
	fw.kept.Store(true)

	sp, stop := runSpeaker(t, peer, 30, fw)
	if err := sp.SetRoutes(routes(p1, p2)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "both routes", func() bool { return sameStale(staleOf(t, r), map[netip.Prefix]bool{p1: false, p2: false}) })
	waitFor(t, "graceful restart negotiated, End-of-RIB sent", func() bool { st := sp.Status(); return st.GracefulRestart && st.EndOfRIBSent })

	stop(ErrRestart)
	waitFor(t, "session gone", func() bool { return r.Established() == 0 })
	if got := staleOf(t, r); !sameStale(got, map[netip.Prefix]bool{p1: true, p2: true}) {
		t.Fatalf("after the restart close: %v; want both kept as stale", got)
	}
	if nh := r.NextHops(p1); !slices.Equal(nh, []netip.Addr{nh1}) {
		t.Fatalf("stale route not forwarded over: next hops %v", nh)
	}

	sp2, _ := runSpeaker(t, peer, 30, fw)
	if err := sp2.SetPendingRoutes(routes(p1), Families...); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "p1 announced again", func() bool { return sameStale(staleOf(t, r), map[netip.Prefix]bool{p1: false, p2: true}) })
	time.Sleep(200 * time.Millisecond)
	if got := staleOf(t, r); !sameStale(got, map[netip.Prefix]bool{p1: false, p2: true}) || sp2.Status().EndOfRIBSent {
		t.Fatalf("before End-of-RIB: %v (End-of-RIB sent %v); want p2 still stale", got, sp2.Status().EndOfRIBSent)
	}
	if err := sp2.SetRoutes(routes(p1)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "End-of-RIB: the stale p2 deleted", func() bool { return sameStale(staleOf(t, r), map[netip.Prefix]bool{p1: false}) })
}

// TestGracefulRestartTimeLimitsStaleRoutes: a speaker that does not come back
// within its restart time loses its routes then, not before.
func TestGracefulRestartTimeLimitsStaleRoutes(t *testing.T) {
	r, peer := startHelper(t, time.Minute)
	fw := &forwarding{}
	fw.kept.Store(true)
	sp, stop := runSpeaker(t, peer, 1, fw)
	if err := sp.SetRoutes(routes(p1)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "route", func() bool { return len(r.Prefixes()) == 1 && sp.Status().GracefulRestart })
	stop(ErrRestart)
	start := time.Now()
	waitFor(t, "session gone", func() bool { return r.Established() == 0 })
	if got := staleOf(t, r); !sameStale(got, map[netip.Prefix]bool{p1: true}) {
		t.Fatalf("after the restart close: %v", got)
	}
	waitFor(t, "stale route deleted at the restart time", func() bool { return len(r.Prefixes()) == 0 })
	if el := time.Since(start); el < 800*time.Millisecond {
		t.Fatalf("deleted after %v, before the 1s restart time", el)
	}
}

// TestGracefulRestartWithoutForwardingDropsAtOnce: a restarted speaker whose
// data plane did not keep forwarding (F = 0) makes the helper delete the
// stale routes as soon as the new session is up, without waiting for
// End-of-RIB.
func TestGracefulRestartWithoutForwardingDropsAtOnce(t *testing.T) {
	r, peer := startHelper(t, time.Minute)
	fw := &forwarding{}
	fw.kept.Store(true)
	sp, stop := runSpeaker(t, peer, 30, fw)
	if err := sp.SetRoutes(bothFamilies([]netip.Prefix{p1}, v6a)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "routes", func() bool { return len(r.Prefixes()) == 2 && sp.Status().GracefulRestart })
	stop(ErrRestart)
	waitFor(t, "kept as stale", func() bool {
		return r.Established() == 0 && sameStale(staleOf(t, r), map[netip.Prefix]bool{p1: true, v6a: true})
	})

	fw.kept.Store(false) // the data plane went with the process
	sp2, _ := runSpeaker(t, peer, 30, fw)
	if err := sp2.SetPendingRoutes(nil, Families...); err != nil { // End-of-RIB held: the F bit alone must clear them
		t.Fatal(err)
	}
	waitFor(t, "new session", func() bool { return r.Established() == 1 })
	waitFor(t, "stale routes deleted on the new session", func() bool { return len(r.Prefixes()) == 0 })
	if sp2.Status().EndOfRIBSent {
		t.Fatal("End-of-RIB sent for a pending set")
	}
}

// TestCeaseEndsGracefulRestart: a plain stop (the session is removed) still
// sends Cease, and a helper drops the routes at once; so does a stop for a
// restart toward a peer that did not advertise the capability.
func TestCeaseEndsGracefulRestart(t *testing.T) {
	fw := &forwarding{}
	fw.kept.Store(true)
	t.Run("plain stop", func(t *testing.T) {
		r, peer := startHelper(t, time.Minute)
		sp, stop := runSpeaker(t, peer, 30, fw)
		if err := sp.SetRoutes(routes(p1)); err != nil {
			t.Fatal(err)
		}
		waitFor(t, "route", func() bool { return len(r.Prefixes()) == 1 && sp.Status().GracefulRestart })
		stop(nil)
		waitFor(t, "dropped at once", func() bool { return r.Established() == 0 && len(r.Prefixes()) == 0 })
	})
	t.Run("restart toward a peer without the capability", func(t *testing.T) {
		r, peer := startPlainReceiver(t)
		sp, stop := runSpeaker(t, peer, 30, fw)
		if err := sp.SetRoutes(routes(p1)); err != nil {
			t.Fatal(err)
		}
		waitFor(t, "route", func() bool { return len(r.Prefixes()) == 1 && sp.Status().Established })
		if sp.Status().GracefulRestart {
			t.Fatal("graceful restart negotiated with a peer that did not advertise it")
		}
		stop(ErrRestart)
		waitFor(t, "dropped at once", func() bool { return r.Established() == 0 && len(r.Prefixes()) == 0 })
	})
}

func startPlainReceiver(t *testing.T) (*Receiver, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := NewReceiver(ReceiverConfig{LocalAS: 64496, RouterID: netip.MustParseAddr("198.51.100.1"), HoldTime: 9, Logger: quiet()})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Serve(ctx, ln) }()
	t.Cleanup(func() { cancel(); <-done })
	return r, ln.Addr().String()
}

// TestOpenCarriesGracefulRestart: the capability round-trips through the
// generated writer and reader with its R bit, restart time and F bit, and an
// OPEN without it reads as absent.
func TestOpenCarriesGracefulRestart(t *testing.T) {
	for _, tc := range []openGR{
		{restartTime: 120, restarting: true, families: Families, forwarding: true},
		{restartTime: 4095, families: []Family{IPv4Unicast}},
		{restartTime: 30, families: []Family{IPv6Unicast}, forwarding: true},
		{}, // helper only
	} {
		b, err := encodeOpen(64497, 90, nh1, Families, &tc)
		if err != nil {
			t.Fatal(err)
		}
		var p wire.BGPPacket
		if err := p.DecodeExactCopy(b); err != nil {
			t.Fatalf("%+v: %v", tc, err)
		}
		got := gracefulRestartOf(p.Open().Options)
		want := peerGR{present: true, restartTime: tc.restartTime, restarting: tc.restarting, families: setOf(tc.families...)}
		if tc.forwarding {
			want.forwarding = want.families
		}
		if got != want {
			t.Fatalf("%+v: read %+v, want %+v", tc, got, want)
		}
	}
	b, err := encodeOpen(64497, 90, nh1, Families, nil)
	if err != nil {
		t.Fatal(err)
	}
	var p wire.BGPPacket
	if err := p.DecodeExactCopy(b); err != nil {
		t.Fatal(err)
	}
	if got := gracefulRestartOf(p.Open().Options); got.present {
		t.Fatalf("OPEN without the capability read as %+v", got)
	}
	if _, err := encodeOpen(64497, 90, nh1, Families, &openGR{restartTime: 4096}); err == nil {
		t.Fatal("restart time 4096 encoded")
	}
	if err := (&Config{RouterID: nh1, LocalAS: 64497, GracefulRestart: GracefulRestart{RestartTime: 4096}}).validate(); err == nil ||
		errors.Is(err, ErrRestart) {
		t.Fatalf("validate restart time 4096: %v", err)
	}
}

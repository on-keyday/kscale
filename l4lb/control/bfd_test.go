package control

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/on-keyday/kscale/dataplane"
	"github.com/on-keyday/kscale/l4lb/l4lbdrv"
)

// bfdStub is a linkDriver with a BFD session whose state the test sets.
type bfdStub struct {
	*linkDriver
	mu       sync.Mutex
	declared []l4lbdrv.BFDSession
	st       l4lbdrv.BFDStatus
	err      error
}

func (d *bfdStub) UpdateBFD(s l4lbdrv.BFDSession) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.declared = append(d.declared, s)
	return d.err
}

func (d *bfdStub) BFDStatus() (l4lbdrv.BFDStatus, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.st, d.err
}

func (d *bfdStub) set(st l4lbdrv.BFDStatus) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.st = st
}

// newBFDController is newNodeController on a driver with BFD.
func newBFDController(t *testing.T) (*Controller, *bfdStub) {
	t.Helper()
	link := &xdpLink{}
	c, ld := newNodeController(t, bgpNode, link)
	d := &bfdStub{linkDriver: ld}
	c.factory = func(*l4lbdrv.FixedConfig, *l4lbdrv.DynamicConfig, Driver) (Driver, error) {
		link.attached.Store(true)
		return d, nil
	}
	return c, d
}

// TestBFDFailureEndsSession: the BGP session ends when the BFD session fails, long
// before the hold time, and comes back; one failure ends one session. The router turning
// BFD off ends none.
func TestBFDFailureEndsSession(t *testing.T) {
	r, router := startBGPRouter(t)
	c, d := newBFDController(t)
	must(t, c.Start(context.Background()))
	sp := session(router)
	sp.HoldTime, sp.BFDInterval = 90, 200
	must(t, c.SetBgpSpeaker(dataplane.BgpSpeakerSetting{Speaker: sp, VIPs: []netip.Addr{bgpVIP}}))
	since := func() time.Time {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.bgpSp == nil {
			return time.Time{}
		}
		return c.bgpSp.Status().Since // zero unless Established
	}
	waitFor(t, "VIP route", func() bool { return len(r.Paths(bgpVIPNet)) == 1 && !since().IsZero() })
	first := since()
	want := l4lbdrv.BFDSession{Peer: router.Addr(), Local: bgpNode, Interval: 200 * time.Millisecond, DetectMult: 3}
	d.mu.Lock()
	if len(d.declared) != 1 || d.declared[0] != want {
		t.Errorf("declared to the driver: %+v, want once %+v", d.declared, want)
	}
	d.mu.Unlock()
	keeps := func(what string, session time.Time) {
		t.Helper()
		time.Sleep(5 * bfdPoll)
		if got := since(); !got.Equal(session) {
			t.Fatalf("%s: the BGP session of %v is now %v", what, session, got)
		}
	}
	d.set(l4lbdrv.BFDStatus{Up: true, Detect: 600 * time.Millisecond})
	keeps("BFD came up", first)
	if s := bgpStat(c).BgpSession; !strings.HasPrefix(s, "established") || !strings.Contains(s, "bfd up") {
		t.Errorf("session stat %q", s)
	}
	d.set(l4lbdrv.BFDStatus{AdminDown: true})
	keeps("the router turned BFD off", first)
	d.set(l4lbdrv.BFDStatus{Up: true})
	keeps("BFD came up again", first)

	d.set(l4lbdrv.BFDStatus{Expired: true})
	waitFor(t, "a new BGP session", func() bool { s := since(); return !s.IsZero() && !s.Equal(first) })
	second := since()
	if e := bgpStat(c).BgpLastError; !strings.Contains(e, "bfd") || !strings.Contains(e, "code 6 subcode 10") {
		t.Errorf("last error %q, want bfd and Cease / BFD Down", e)
	}
	d.set(l4lbdrv.BFDStatus{Downs: 1}) // the program counts the same failure
	keeps("the failure counted by the program", second)
	d.set(l4lbdrv.BFDStatus{Up: true, Downs: 1})
	keeps("BFD came up after the failure", second)
	d.set(l4lbdrv.BFDStatus{Up: true, Downs: 2}) // down and up between two looks
	waitFor(t, "a third BGP session", func() bool { s := since(); return !s.IsZero() && !s.Equal(second) })
}

// TestBFDFailureBeforeFirstLook: a session that had run out before the agent first looked
// (it was restarted during an outage) is no news, also when the program counts it later.
func TestBFDFailureBeforeFirstLook(t *testing.T) {
	_, router := startBGPRouter(t)
	c, d := newBFDController(t)
	d.set(l4lbdrv.BFDStatus{Expired: true, Downs: 3})
	must(t, c.Start(context.Background()))
	sp := session(router)
	sp.BFDInterval = 200
	must(t, c.SetBgpSpeaker(dataplane.BgpSpeakerSetting{Speaker: sp, VIPs: []netip.Addr{bgpVIP}}))
	since := func() time.Time {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.bgpSp == nil || c.bfdSeen == nil {
			return time.Time{}
		}
		return c.bgpSp.Status().Since
	}
	waitFor(t, "established", func() bool { return !since().IsZero() })
	first := since()
	for _, st := range []l4lbdrv.BFDStatus{{Downs: 4}, {Up: true, Downs: 4}} {
		d.set(st)
		time.Sleep(5 * bfdPoll)
		if now := since(); !now.Equal(first) {
			t.Fatalf("%+v: the BGP session of %v is now %v", st, first, now)
		}
	}
	d.set(l4lbdrv.BFDStatus{Downs: 5})
	waitFor(t, "a new BGP session", func() bool { s := since(); return !s.IsZero() && !s.Equal(first) })
}

// TestBFDUpdateRetried: a session the driver could not program is programmed again.
func TestBFDUpdateRetried(t *testing.T) {
	_, router := startBGPRouter(t)
	c, d := newBFDController(t)
	d.err = errors.New("map update failed")
	must(t, c.Start(context.Background()))
	sp := session(router)
	sp.BFDInterval = 200
	must(t, c.SetBgpSpeaker(dataplane.BgpSpeakerSetting{Speaker: sp}))
	n := func() int { d.mu.Lock(); defer d.mu.Unlock(); return len(d.declared) }
	waitFor(t, "a second try", func() bool { return n() >= 2 })
	d.mu.Lock()
	d.err = nil
	d.mu.Unlock()
	waitFor(t, "programmed", func() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.dyn.BFD != nil })
}

// TestBFDDeclaredToDriver: the driver is told that there is no session when BFD or the
// BGP session is not declared, also by an agent that never ran one (an earlier agent may
// have); before the control plane has said anything it is not told.
func TestBFDDeclaredToDriver(t *testing.T) {
	_, router := startBGPRouter(t)
	c, d := newBFDController(t)
	must(t, c.Start(context.Background()))
	c.mu.Lock()
	if c.dyn.BFD != nil {
		t.Errorf("before any declaration: %+v", c.dyn.BFD)
	}
	c.mu.Unlock()
	last := func() (int, l4lbdrv.BFDSession) {
		d.mu.Lock()
		defer d.mu.Unlock()
		if len(d.declared) == 0 {
			return 0, l4lbdrv.BFDSession{}
		}
		return len(d.declared), d.declared[len(d.declared)-1]
	}
	must(t, c.SetBgpSpeaker(dataplane.BgpSpeakerSetting{}))
	if n, s := last(); n != 1 || s != (l4lbdrv.BFDSession{}) {
		t.Fatalf("no BGP session: %d declarations, last %+v", n, s)
	}
	sp := session(router)
	sp.BFDInterval, sp.BFDDetectMult = 300, 5
	must(t, c.SetBgpSpeaker(dataplane.BgpSpeakerSetting{Speaker: sp}))
	waitFor(t, "BFD declared", func() bool { _, s := last(); return s.DetectMult == 5 })
	sp.BFDInterval, sp.BFDDetectMult = 0, 0
	must(t, c.SetBgpSpeaker(dataplane.BgpSpeakerSetting{Speaker: sp}))
	waitFor(t, "BFD off", func() bool { n, s := last(); return n == 3 && s == (l4lbdrv.BFDSession{}) })

	sp.BFDInterval = 20
	if err := c.SetBgpSpeaker(dataplane.BgpSpeakerSetting{Speaker: sp}); err == nil {
		t.Error("an interval of 20 ms was accepted")
	}
}

// TestBFDUnsupportedObject: an object without BFD does not stop the BGP session, and the
// stat says so.
func TestBFDUnsupportedObject(t *testing.T) {
	r, router := startBGPRouter(t)
	c, d := newBFDController(t)
	d.err = l4lbdrv.ErrNoBFD
	must(t, c.Start(context.Background()))
	sp := session(router)
	sp.BFDInterval = 300
	must(t, c.SetBgpSpeaker(dataplane.BgpSpeakerSetting{Speaker: sp, VIPs: []netip.Addr{bgpVIP}}))
	waitFor(t, "VIP route", func() bool { return len(r.Paths(bgpVIPNet)) == 1 })
	waitFor(t, "stat", func() bool { return strings.Contains(bgpStat(c).BgpSession, "bfd not running: the balancer object") })
}

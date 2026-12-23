package control

import (
	"context"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/on-keyday/kscale/dataplane"
	"github.com/on-keyday/kscale/l4lb/l4lbdrv"
)

// attachDriver is a linkDriver whose monitor reports what the test sets.
type attachDriver struct {
	linkDriver
	mu       sync.Mutex
	problem  string
	detached bool
}

func (d *attachDriver) AttachProblem() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.problem
}

func (d *attachDriver) Detached() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.detached
}

func (d *attachDriver) set(problem string, detached bool) {
	d.mu.Lock()
	d.problem, d.detached = problem, detached
	d.mu.Unlock()
	d.link.attached.Store(!detached)
}

// TestBGPFollowsXDPAttachment: the VIP route is withdrawn while the balancer's program is
// off the interface and announced again once it is back, in the same session and without
// waiting for the next bgpPoll. A problem with which the node still forwards changes no
// route.
func TestBGPFollowsXDPAttachment(t *testing.T) {
	r, router := startGRRouter(t)
	link := &xdpLink{}
	c, _ := newNodeController(t, bgpNode, link)
	d := &attachDriver{linkDriver: linkDriver{link: link}}
	d.logger = quietLogger()
	d.supported.Store(true)
	c.factory = func(*l4lbdrv.FixedConfig, *l4lbdrv.DynamicConfig, Driver) (Driver, error) {
		d.set("", false)
		return d, nil
	}
	c.bgpPollEvery = time.Hour
	must(t, c.Start(context.Background()))
	must(t, c.SetBgpSpeaker(dataplane.BgpSpeakerSetting{Speaker: session(router), VIPs: []netip.Addr{bgpVIP}}))
	announced := func() bool { return slices.Equal(r.NextHops(bgpVIPNet), []netip.Addr{bgpNode}) }
	waitFor(t, "VIP route", announced)
	c.mu.Lock()
	sp := c.bgpSp
	c.mu.Unlock()
	since := sp.Status().Since

	d.set("the XDP link runs another program: another agent took it over", false)
	for end := time.Now().Add(5 * bfdPoll); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if !announced() {
			t.Fatal("withdrawn while the node still forwards")
		}
	}

	for range 2 {
		d.set("the balancer XDP program is not attached: another XDP program is on the interface", true)
		waitFor(t, "off: withdrawn", func() bool { return len(r.Paths(bgpVIPNet)) == 0 })
		waitFor(t, "reason in status", func() bool { return leftOutMentions(bgpStat(c), reasonDetached) })
		d.set("", false)
		waitFor(t, "back on: announced", announced)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if st := sp.Status(); c.bgpSp != sp || !st.Established || !st.Since.Equal(since) {
		t.Fatal("the session did not last")
	}
}

package control

import (
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/dataplane"
)

// TestBGPProtectionChange: a change of the session protection alone closes the session
// as for a restart, so the router keeps the VIP route while its side is changed; the
// stats name the protection, and neither they nor the log hold the key. Turned on
// together with another router, the old one gets a Cease and drops the route.
func TestBGPProtectionChange(t *testing.T) {
	const key = "s3cret-Key"
	r, router := startGRRouter(t) // without TCP MD5, so a node that signs cannot connect
	link := &xdpLink{}
	c, _ := newNodeController(t, bgpNode, link)
	var log strings.Builder
	c.logger = slog.New(slog.NewJSONHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	must(t, c.Start(context.Background()))
	vips := []netip.Addr{bgpVIP}
	plain, signed := session(router), session(router)
	signed.GTSMHops, signed.TCPMD5Key = 1, key

	must(t, c.SetBgpSpeaker(dataplane.BgpSpeakerSetting{Speaker: plain, VIPs: vips}))
	waitFor(t, "VIP route", func() bool { return slices.Equal(stale(r), []bool{false}) })
	if s := bgpStat(c).BgpSession; strings.Contains(s, "protected") {
		t.Errorf("no protection declared, stats say %q", s)
	}

	must(t, c.SetBgpSpeaker(dataplane.BgpSpeakerSetting{Speaker: signed, VIPs: vips}))
	waitFor(t, "session closed", func() bool { return r.Established() == 0 })
	time.Sleep(200 * time.Millisecond)
	if got := stale(r); !slices.Equal(got, []bool{true}) {
		t.Fatalf("paths stale=%v; want the route kept, stale", got)
	}
	if s := bgpStat(c).BgpSession; !strings.HasPrefix(s, "connecting") || !strings.Contains(s, "protected by GTSM (TTL >= 255), TCP MD5") {
		t.Errorf("stats say %q", s)
	}
	// Back to what the router has.
	must(t, c.SetBgpSpeaker(dataplane.BgpSpeakerSetting{Speaker: plain, VIPs: vips}))
	waitFor(t, "route announced again", func() bool { return slices.Equal(stale(r), []bool{false}) })

	_, other := startGRRouter(t)
	signed.Peer = other
	must(t, c.SetBgpSpeaker(dataplane.BgpSpeakerSetting{Speaker: signed, VIPs: vips}))
	waitFor(t, "route dropped by the router left behind", func() bool { return len(stale(r)) == 0 })

	stats := bgpStat(c).BgpSession + bgpStat(c).BgpLastError
	c.CloseBGP() // the log is quiet from here
	if strings.Contains(log.String()+stats, key) {
		t.Errorf("the key is in the log or the stats:\n%s\n%s", log.String(), stats)
	}
	if !strings.Contains(log.String(), "bgp connected") {
		t.Errorf("the speaker logged nothing:\n%s", log.String())
	}
}

func TestSetBgpSpeakerRefusesBadKey(t *testing.T) {
	c, _ := newBGPController(t)
	s := session(netip.MustParseAddrPort("198.51.100.1:179"))
	s.TCPMD5Key = "bad\nkey"
	if err := c.SetBgpSpeaker(dataplane.BgpSpeakerSetting{Speaker: s}); err == nil || strings.Contains(err.Error(), "bad") {
		t.Errorf("err = %v, want a refusal without the key", err)
	}
}

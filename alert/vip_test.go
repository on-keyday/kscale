package alert

import (
	"errors"
	"strings"
	"testing"
	"time"

	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
)

func vipStats(vips ...string) *pbstat.StatBatch {
	app := &pbstat.CdnAppRealtimeStat{}
	if vips != nil {
		app.Vip = &pbstat.StringList{Items: vips}
	}
	return &pbstat.StatBatch{Stats: []*pbstat.Stats{{CommonName: "n"}, {CdnAppRealtime: app}}}
}

// A net node that was sent the VIPs and does not report one of a family is told of by
// itself, whatever other nodes have.
func TestVipNotTaken(t *testing.T) {
	const v4, other4, v6 = "192.0.2.10", "192.0.2.11", "2001:db8::10"
	pushed := func(e *Evaluator) { e.Reconcile.Record("vip", "n", 1, time.Now().Add(-time.Minute), nil) }
	for _, c := range []struct {
		name     string
		dpType   string
		declared []string
		reported []string
		status   func(*Evaluator)
		want     string // the VIPs in the message
	}{
		{"both taken", "net", []string{v4, v6}, []string{v4, v6}, pushed, ""},
		{"none taken", "net", []string{v4, v6}, nil, pushed, v4 + ", " + v6},
		{"the IPv4 one is missing", "net", []string{v4, v6}, []string{v6}, pushed, v4},
		{"the IPv6 one is missing", "net", []string{v4, v6}, []string{v4}, pushed, v6},
		{"it holds one of two of a family", "net", []string{v4, other4}, []string{other4}, pushed, ""},
		{"none declared", "net", nil, nil, pushed, ""},
		{"not a net node", "popcache", []string{v4}, nil, pushed, ""},
		{"not pushed yet", "net", []string{v4}, nil, func(*Evaluator) {}, ""},
		{"pushed after its stats", "net", []string{v4}, nil, func(e *Evaluator) {
			e.Reconcile.Record("vip", "n", 1, time.Now(), nil)
		}, ""},
		{"withheld from it", "net", []string{v4, v6}, []string{v4}, func(e *Evaluator) {
			pushed(e)
			e.Reconcile.SetWithheld("vip", "n", 1, map[string]string{v6: "an older agent"})
		}, ""},
	} {
		e := typedEnv(t, c.dpType, "n")
		e.DeclaredVIPs = func() []string { return c.declared }
		c.status(e)
		e.Stat.Set("n", vipStats(c.reported...))
		got := e.evaluate(time.Now())
		a, ok := got[key(KindVipNotTaken, "n")]
		if ok != (c.want != "") || ok && (a.Severity != SevWarning || !strings.Contains(a.Message, "the VIP "+c.want+":")) || len(got) > 1 {
			t.Errorf("%s: %+v, want %q", c.name, got, c.want)
		}
	}

	// A push that failed is a reconcile_error, and not told a second time.
	e := typedEnv(t, "net", "n")
	e.DeclaredVIPs = func() []string { return []string{v6} }
	e.Reconcile.Record("vip", "n", 1, time.Now().Add(-time.Minute), errors.New("no sit"))
	e.Stat.Set("n", vipStats())
	if got := e.evaluate(time.Now()); len(got) != 1 || got[reconcileKey("n", "vip")].Kind != KindReconcileError {
		t.Errorf("a failed push: %+v", got)
	}
}

// Old stats neither start nor end the alert.
func TestVipNotTakenStale(t *testing.T) {
	e := typedEnv(t, "net", "n")
	e.DeclaredVIPs = func() []string { return []string{"192.0.2.10"} }
	e.Reconcile.Record("vip", "n", 1, time.Now().Add(-time.Minute), nil)
	e.Stat.Set("n", vipStats())
	k, late := key(KindVipNotTaken, "n"), time.Now().Add(time.Hour)
	if _, ok := e.evaluate(late)[k]; ok {
		t.Error("started by old stats")
	}
	e.tick(time.Now())
	if _, ok := e.evaluate(late)[k]; !ok {
		t.Error("ended by old stats")
	}
}

// Another push, which its stats do not show yet, does not end the alert; stats that have
// the VIP do.
func TestVipNotTakenOverAPush(t *testing.T) {
	e := typedEnv(t, "net", "n")
	e.DeclaredVIPs = func() []string { return []string{"192.0.2.10"} }
	e.Reconcile.Record("vip", "n", 1, time.Now().Add(-time.Minute), nil)
	e.Stat.Set("n", vipStats())
	e.tick(time.Now())
	since := e.active[key(KindVipNotTaken, "n")].Since
	e.Reconcile.Record("vip", "n", 2, time.Now(), nil)
	e.tick(time.Now())
	if got := e.active[key(KindVipNotTaken, "n")]; since.IsZero() || !got.Since.Equal(since) {
		t.Errorf("after a push: %+v, want it since %v", got, since)
	}
	e.Reconcile.Record("vip", "n", 3, time.Now().Add(-time.Minute), nil)
	e.Stat.Set("n", vipStats("192.0.2.10"))
	if got := e.evaluate(time.Now()); len(got) != 0 {
		t.Errorf("taken again: %+v", got)
	}
}

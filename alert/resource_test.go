package alert

import (
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/access"
	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/peer"
	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
	"github.com/on-keyday/kscale/reconcile"
	"github.com/on-keyday/kscale/service/stats"
)

const gib = 1 << 30

func resourceEnv(t *testing.T, nodes ...string) *Evaluator {
	t.Helper()
	return typedEnv(t, "l4lb", nodes...)
}

func typedEnv(t *testing.T, dpType string, nodes ...string) *Evaluator {
	t.Helper()
	b := dpbroker.New()
	for _, cn := range nodes {
		fc := &certConn{done: make(chan struct{})}
		t.Cleanup(func() { close(fc.done) })
		b.Add(dpType, peer.NewPeer(certClient{fc}, access.NewContextCollector().CollectUser(access.NewUserContext(access.NewRootAuthority(cn), nil))))
	}
	e := &Evaluator{Broker: b, Stat: stats.NewCache(), Reconcile: reconcile.NewStatus(), Logger: slog.Default()}
	e.setDefaults()
	return e
}

func (e *Evaluator) report(cn string, spec *pbstat.HostSpecStat, hr *pbstat.HostRealtimeStat) {
	e.Stat.Set(cn, &pbstat.StatBatch{Stats: []*pbstat.Stats{{CommonName: cn, HostSpec: spec, HostRealtime: hr}}})
}

func disk(total, avail uint64) (*pbstat.HostSpecStat, *pbstat.HostRealtimeStat) {
	return &pbstat.HostSpecStat{DiskTotal: total}, &pbstat.HostRealtimeStat{DiskUsage: total - avail, DiskAvailable: avail}
}

func mem(total, avail uint64) (*pbstat.HostSpecStat, *pbstat.HostRealtimeStat) {
	return &pbstat.HostSpecStat{MemoryTotal: total}, &pbstat.HostRealtimeStat{MemoryUsage: total - avail}
}

func TestDiskAndMemoryLow(t *testing.T) {
	for _, c := range []struct {
		name         string
		of           func(total, avail uint64) (*pbstat.HostSpecStat, *pbstat.HostRealtimeStat)
		kind         string
		total, avail uint64
		sev          string
	}{
		{"small disk, enough", disk, KindDiskLow, 100 * gib, 10 * gib, ""},
		{"small disk, low", disk, KindDiskLow, 100 * gib, 9 * gib, SevWarning},
		{"small disk, very low", disk, KindDiskLow, 100 * gib, 4 * gib, SevCritical},
		{"full disk", disk, KindDiskLow, 100 * gib, 0, SevCritical},
		{"large disk, 1% left", disk, KindDiskLow, 4000 * gib, 40 * gib, ""},
		{"large disk, low", disk, KindDiskLow, 4000 * gib, 19 * gib, SevWarning},
		{"memory, enough", mem, KindMemoryLow, 16 * gib, 2 * gib, ""},
		{"memory, low", mem, KindMemoryLow, 16 * gib, gib, SevWarning},
		{"memory, very low", mem, KindMemoryLow, 16 * gib, gib / 2, SevCritical},
		{"large memory, 2% left", mem, KindMemoryLow, 500 * gib, 10 * gib, ""},
	} {
		e := resourceEnv(t, "low", "fine")
		spec, hr := c.of(c.total, c.avail)
		e.report("low", spec, hr)
		spec, hr = c.of(c.total, c.total/2)
		e.report("fine", spec, hr)
		got := e.evaluate(time.Now())
		want := 1
		if c.sev == "" {
			want = 0
		}
		if a := got[key(c.kind, "low")]; a.Severity != c.sev || len(got) != want {
			t.Errorf("%s: %+v, want severity %q", c.name, got, c.sev)
		}
	}
}

// What was not reported is not judged.
func TestNoTotalNoAlert(t *testing.T) {
	full := &pbstat.HostRealtimeStat{DiskUsage: 100 * gib, MemoryUsage: 16 * gib}
	spec := &pbstat.HostSpecStat{DiskTotal: 100 * gib, MemoryTotal: 16 * gib}
	for name, c := range map[string]struct {
		spec *pbstat.HostSpecStat
		hr   *pbstat.HostRealtimeStat
	}{
		"no spec":                 {nil, full},
		"spec without the totals": {&pbstat.HostSpecStat{CpuCount: 4}, full},
		"nothing read":            {spec, &pbstat.HostRealtimeStat{ServerUptime: 1}},
		"no realtime":             {spec, nil},
	} {
		e := resourceEnv(t, "n")
		e.report("n", c.spec, c.hr)
		if got := e.evaluate(time.Now()); len(got) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestThresholdsCanBeSet(t *testing.T) {
	e := resourceEnv(t, "n")
	spec, hr := disk(100*gib, 30*gib)
	e.report("n", spec, hr)
	e.DiskLowPct, e.DiskLowBytes = 40, 1000*gib
	if got := e.evaluate(time.Now()); len(got) != 1 {
		t.Errorf("30%% left, threshold 40%%: %+v", got)
	}
	spec, hr = disk(100*gib, 0)
	e.report("n", spec, hr)
	e.DiskLowPct = -1
	if got := e.evaluate(time.Now()); len(got) != 0 {
		t.Errorf("turned off: %+v", got)
	}
}

// An alert at the threshold stays until clearly more is available.
func TestDiskLowDoesNotFlap(t *testing.T) {
	e := resourceEnv(t, "n")
	for i, c := range []struct {
		avail uint64
		want  int
	}{{11, 0}, {9, 1}, {11, 1}, {12, 1}, {13, 0}, {11, 0}} {
		spec, hr := disk(100*gib, c.avail*gib)
		e.report("n", spec, hr)
		e.tick(time.Now())
		if got := e.Active(); len(got) != c.want {
			t.Errorf("step %d, %d GiB: %+v, want %d", i, c.avail, got, c.want)
		}
	}
}

// The severity does not come and go either: once critical, the alert stays critical until
// clearly more is available, so a value near the critical line does not add an ERROR line on
// every dip.
func TestDiskLowSeverityDoesNotFlap(t *testing.T) {
	e := resourceEnv(t, "n")
	for i, c := range []struct {
		avail uint64
		want  string
	}{
		{6 * gib, SevWarning},
		{4 * gib, SevCritical},
		{5*gib + gib/2, SevCritical}, // over the critical line, under the one that clears it
		{4 * gib, SevCritical},
		{7 * gib, SevWarning},
	} {
		spec, hr := disk(100*gib, c.avail)
		e.report("n", spec, hr)
		e.tick(time.Now())
		if got := e.Active(); len(got) != 1 || got[0].Severity != c.want {
			t.Errorf("step %d, %.1f GiB left: %+v, want severity %q", i, float64(c.avail)/gib, got, c.want)
		}
	}
}

// Each failing resource of a node is an alert of its own.
func TestReconcileErrorPerResource(t *testing.T) {
	e := resourceEnv(t, "n")
	now := time.Now()
	e.Reconcile.Record("mtu", "n", 1, now, errors.New("a; b"))
	e.Reconcile.Record("node_file", "n", 1, now, errors.New("c"))
	e.Stat.Set("n", &pbstat.StatBatch{Stats: []*pbstat.Stats{{DpObject: &pbstat.DpObjectStat{RefusedObjects: &pbstat.StringList{Items: []string{"x", "y"}}}}}})
	e.tick(now)
	var got []string
	for _, a := range e.Active() {
		got = append(got, a.Message)
	}
	want := "l4lb_object: refused by the agent: x; refused by the agent: y|mtu: a; b|node_file: c"
	if g := strings.Join(got, "|"); g != want {
		t.Errorf("got  %s\nwant %s", g, want)
	}
}

// Each agent of a machine says what uses its disk, also those that do not know it themselves.
func TestDiskLowNamesTheLargestUsers(t *testing.T) {
	e := resourceEnv(t, "s1.l4lb.dp", "s1.workload.dp", "s2.l4lb.dp")
	spec, hr := disk(100*gib, 4*gib)
	for _, cn := range []string{"s1.l4lb.dp", "s2.l4lb.dp"} {
		e.report(cn, spec, hr)
	}
	e.Stat.Set("s1.workload.dp", &pbstat.StatBatch{Stats: []*pbstat.Stats{{CommonName: "s1.workload.dp", HostSpec: spec, HostRealtime: hr},
		{DiskUse: &pbstat.DiskUseStat{DiskUsers: []string{"volume data", "container web"}, DiskUserBytes: []uint64{60 * gib, 3 * gib / 2}}}}})
	got := e.evaluate(time.Now())
	const base = "disk /: 4.0 GiB of 100.0 GiB available (4.0%)"
	for cn, want := range map[string]string{
		"s1.l4lb.dp":     base + "; largest: volume data 60.0 GiB, container web 1.5 GiB",
		"s1.workload.dp": base + "; largest: volume data 60.0 GiB, container web 1.5 GiB",
		"s2.l4lb.dp":     base,
	} {
		if a := got[key(KindDiskLow, cn)]; a.Message != want {
			t.Errorf("%s: %q, want %q", cn, a.Message, want)
		}
	}
}

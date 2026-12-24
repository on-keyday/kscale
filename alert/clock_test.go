package alert

import (
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/nodeclock"
)

// clockEnv is an evaluator that sees node n with the reading returned.
func clockEnv(t *testing.T) (*Evaluator, *nodeclock.Reading) {
	e, r := resourceEnv(t, "n", "unmeasured"), &nodeclock.Reading{}
	e.Clock = func(cn string) (nodeclock.Reading, bool) { return *r, cn == "n" }
	return e, r
}

func TestClockOffset(t *testing.T) {
	const m, s = time.Minute, time.Second
	for _, c := range []struct {
		name        string
		offset, err time.Duration
		sev, msg    string
	}{
		{"equal", 0, 0, "", ""},
		{"behind, within the limit", -m, 0, "", ""},
		{"ahead, within the limit", m, 0, "", ""},
		{"behind", -m - s, 0, SevWarning, "1m1s behind the control plane's; from 5m0s on"},
		{"ahead", m + s, 0, SevWarning, "1m1s ahead of the control plane's"},
		{"perhaps behind", -m - s, 2 * s, "", ""},
		{"refuses certificates", -5*m - s, 0, SevCritical, "behind the control plane's: it refuses"},
		{"perhaps refuses certificates", -5*m - s, 2 * s, SevWarning, "behind"},
		{"far ahead", 24 * time.Hour, 0, SevWarning, "24h0m0s ahead of"},
	} {
		e, r := clockEnv(t)
		now := time.Now()
		*r = nodeclock.Reading{Offset: c.offset, Error: c.err, At: now}
		got := e.evaluate(now)
		a, ok := got[key(KindClockOffset, "n")]
		if ok != (c.sev != "") || a.Severity != c.sev || !strings.Contains(a.Message, c.msg) || (ok && len(got) != 1) || (!ok && len(got) != 0) {
			t.Errorf("%s: %+v, want %q %q", c.name, got, c.sev, c.msg)
		}
	}
}

func TestClockOffsetLimitCanBeSet(t *testing.T) {
	e, r := clockEnv(t)
	now := time.Now()
	*r = nodeclock.Reading{Offset: -10 * time.Second, At: now}
	e.ClockOffset = 5 * time.Second
	if got := e.evaluate(now); len(got) != 1 {
		t.Errorf("limit 5s: %+v", got)
	}
	e.ClockOffset = time.Hour
	r.Offset = -6 * time.Minute
	if got := e.evaluate(now); got[key(KindClockOffset, "n")].Severity != SevCritical {
		t.Errorf("limit 1h, refuses certificates: %+v", got)
	}
	r.Offset = 6 * time.Minute
	if got := e.evaluate(now); len(got) != 0 {
		t.Errorf("limit 1h, ahead: %+v", got)
	}
	r.Offset = -time.Hour
	e.ClockOffset = -1
	if got := e.evaluate(now); len(got) != 0 {
		t.Errorf("turned off: %+v", got)
	}
}

func TestClockUnsynced(t *testing.T) {
	e, r := clockEnv(t)
	now := time.Now()
	for _, c := range []struct {
		kernel *nodeclock.Kernel
		want   int
	}{{nil, 0}, {&nodeclock.Kernel{Synced: true}, 0}, {&nodeclock.Kernel{}, 1}} {
		*r = nodeclock.Reading{At: now, Kernel: c.kernel}
		got := e.evaluate(now)
		if _, ok := got[key(KindClockUnsynced, "n")]; len(got) != c.want || ok != (c.want == 1) {
			t.Errorf("%+v: %+v", c.kernel, got)
		}
	}
}

// An offset at the limit does not come and go, and an old reading neither starts nor ends
// an alert.
func TestClockAlertsDoNotFlap(t *testing.T) {
	e, r := clockEnv(t)
	now := time.Now()
	const old = time.Hour
	for i, c := range []struct {
		offset, age time.Duration
		synced      bool
		want        int
	}{
		{-2 * time.Minute, old, false, 0},
		{-61 * time.Second, 0, false, 2},
		{-59 * time.Second, 0, true, 1},
		{0, old, true, 1},
		{-47 * time.Second, 0, true, 0},
		{-59 * time.Second, 0, true, 0},
	} {
		*r = nodeclock.Reading{Offset: c.offset, At: now.Add(-c.age), Kernel: &nodeclock.Kernel{Synced: c.synced}}
		e.tick(now)
		if got := e.Active(); len(got) != c.want {
			t.Errorf("step %d: %+v, want %d", i, got, c.want)
		}
	}
}

// An alert that becomes critical is logged again, and only then.
func TestBecomingCriticalIsLogged(t *testing.T) {
	e, r := clockEnv(t)
	var log strings.Builder
	e.Logger = slog.New(slog.NewTextHandler(&log, nil))
	now := time.Now()
	for i, c := range []struct {
		offset time.Duration
		want   string // the level of the line; "": none
	}{{-2 * time.Minute, "WARN"}, {-3 * time.Minute, ""}, {-6 * time.Minute, "ERROR"}, {-7 * time.Minute, ""}, {-3 * time.Minute, ""}} {
		log.Reset()
		*r = nodeclock.Reading{Offset: c.offset, At: now}
		e.tick(now)
		if got := log.String(); (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("step %d: logged %q, want %q", i, got, c.want)
		}
	}
}

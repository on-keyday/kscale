package main

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// The watch logs a missing guard once, not at every look, and its metrics tell
// "none missing" from "could not look" and from a look that is long ago.
func TestGuardWatch(t *testing.T) {
	var (
		log     bytes.Buffer
		missing []string
		err     error
	)
	now := time.Unix(1_700_000_000, 0)
	g := &guardWatch{
		check:  func() ([]string, error) { return missing, err },
		every:  30 * time.Second,
		logger: slog.New(slog.NewTextHandler(&log, nil)),
		now:    func() time.Time { return now },
	}
	reg := prometheus.NewRegistry()
	reg.MustRegister(g)
	const none = -1
	expect := func(when string, wantOK, wantMissing float64, wantLog string) {
		t.Helper()
		fams, gerr := reg.Gather()
		if gerr != nil {
			t.Fatal(gerr)
		}
		got := map[string]float64{"ksdk_workload_pod_guard_missing": none}
		for _, f := range fams {
			got[f.GetName()] = f.Metric[0].Gauge.GetValue()
		}
		if ok, m := got["ksdk_workload_pod_guard_check_ok"], got["ksdk_workload_pod_guard_missing"]; ok != wantOK || m != wantMissing {
			t.Errorf("%s: check_ok %v missing %v, want %v and %v", when, ok, m, wantOK, wantMissing)
		}
		if l := log.String(); !strings.Contains(l, wantLog) || (wantLog == "" && l != "") {
			t.Errorf("%s: log %q, want %q", when, l, wantLog)
		}
		log.Reset()
	}

	expect("before the first look", 0, none, "")
	g.look()
	expect("all guarded", 1, 0, "")
	missing = []string{"ksc0123456789ab ingress", "ksc0123456789ab egress"}
	g.look()
	expect("lost", 1, 2, "ksc0123456789ab ingress")
	g.look()
	expect("still lost", 1, 2, "")
	missing, err = missing[:1], errors.New("query refused")
	g.look()
	expect("one hook not readable", 0, 1, "query refused")
	missing = nil
	g.look()
	expect("nothing readable", 0, none, "")
	err = nil
	g.look()
	expect("readable again", 1, 0, "every pod can be looked at again")
	missing = []string{"ksc0123456789ab egress"}
	g.look()
	log.Reset()
	missing = nil
	g.look()
	expect("back", 1, 0, "back on every pod")
	now = now.Add(2 * time.Minute)
	expect("the look is old", 0, none, "")
}

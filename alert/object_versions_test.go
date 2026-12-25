package alert

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
	"github.com/on-keyday/kscale/reconcile"
)

func (e *Evaluator) runs(cn, sum string, refused ...string) {
	e.runsObject(cn, "balancer/lb=lb.o@sha256:"+sum, refused...)
}

func (e *Evaluator) runsObject(cn, object string, refused ...string) {
	st := &pbstat.DpObjectStat{LoadedObjects: &pbstat.StringList{Items: []string{object}}}
	if len(refused) > 0 {
		st.RefusedObjects = &pbstat.StringList{Items: refused}
	}
	e.Stat.Set(cn, &pbstat.StatBatch{Stats: []*pbstat.Stats{{DpObject: st}}})
}

func TestObjectMismatch(t *testing.T) {
	const a, b = "aaaaaaaaaaaa", "bbbbbbbbbbbb"
	e := resourceEnv(t, "n1", "n2")
	e.runs("n1", a)
	e.runs("n2", a)
	e.runs("disconnected", b)
	if got := e.evaluate(time.Now()); len(got) != 0 {
		t.Fatalf("the same on both nodes: %+v", got)
	}
	e.runs("n2", b)
	got := e.evaluate(time.Now())
	if al := got[key(KindObjectMismatch, "balancer/lb=lb.o")]; len(got) != 1 || al.Severity != SevWarning ||
		!strings.Contains(al.Message, a+" on n1") || !strings.Contains(al.Message, b+" on n2") {
		t.Fatalf("different: %+v", got)
	}
}

// Nodes that are declared different contents of one file and run them are as they should be;
// of two that are declared the same, the one that runs another is named.
func TestObjectMismatchOfDeclaredFiles(t *testing.T) {
	const a, b = "aaaaaaaaaaaa", "bbbbbbbbbbbb"
	e := resourceEnv(t, "n1", "n2")
	declared := map[string]string{"n1": a, "n2": b}
	e.DeclaredObjects = func(_, cn string) map[string]string {
		return map[string]string{"balancer/lb=lb.o": "sha256:" + declared[cn] + "0000"}
	}
	e.runs("n1", a)
	e.runs("n2", b)
	if got := e.evaluate(time.Now()); len(got) != 0 {
		t.Fatalf("each runs its own: %+v", got)
	}
	declared["n2"] = a
	if got := e.evaluate(time.Now()); len(got) != 1 || got[key(KindObjectOutdated, "n2")].Message == "" {
		t.Fatalf("n2 is behind n1: %+v", got)
	}
}

// Stats that no longer come neither end an alert nor start one.
func TestObjectAlertsOfStaleStats(t *testing.T) {
	const a, b = "aaaaaaaaaaaa", "bbbbbbbbbbbb"
	for _, declared := range []bool{false, true} {
		e := resourceEnv(t, "n1", "n2")
		if declared {
			e.DeclaredObjects = func(string, string) map[string]string {
				return map[string]string{"balancer/lb=lb.o": "sha256:" + a + "0000"}
			}
		}
		count := func() (n int) {
			for _, al := range e.Active() {
				if al.Kind == KindObjectMismatch || al.Kind == KindObjectOutdated {
					n++
				}
			}
			return n
		}
		e.runs("n1", a)
		e.runs("n2", b)
		later := time.Now().Add(2 * statMaxAge)
		e.tick(later)
		if count() != 0 {
			t.Fatalf("declared %v: started by old stats: %+v", declared, e.Active())
		}
		e.tick(time.Now())
		e.tick(later)
		if count() != 1 {
			t.Fatalf("declared %v: %+v, want the alert kept", declared, e.Active())
		}
	}
}

func TestObjectOutdated(t *testing.T) {
	const a, b = "aaaaaaaaaaaa", "bbbbbbbbbbbb"
	e := resourceEnv(t, "n1")
	e.DeclaredObjects = func(dpType, cn string) map[string]string {
		if dpType != "l4lb" || cn != "n1" {
			t.Errorf("asked for %s %s", dpType, cn)
		}
		return map[string]string{"balancer/lb=lb.o": "sha256:" + b + "0000"}
	}
	e.runs("n1", b)
	if got := e.evaluate(time.Now()); len(got) != 0 {
		t.Fatalf("runs the declared content: %+v", got)
	}
	e.runs("n1", a)
	got := e.evaluate(time.Now())
	if al := got[key(KindObjectOutdated, "n1")]; len(got) != 1 || !strings.Contains(al.Message, a) || !strings.Contains(al.Message, b) {
		t.Fatalf("runs another content: %+v", got)
	}

	// Refused: one alert, that says so.
	e.runs("n1", a, "balancer: lb.o: size mismatch")
	if got := e.evaluate(time.Now()); len(got) != 1 || got[reconcileKey("n1", "l4lb_object")].Message == "" {
		t.Fatalf("refused by the agent: %+v", got)
	}
	e.runs("n1", a)
	e.Reconcile.Record("l4lb_object", "n1", 1, time.Now(), errors.New("rejected"))
	if got := e.evaluate(time.Now()); len(got) != 1 || got[reconcileKey("n1", "l4lb_object")].Message == "" {
		t.Fatalf("the push failed: %+v", got)
	}
	e.Reconcile.Record("l4lb_object", "n1", 2, time.Now(), nil)
	e.Reconcile.Record("node_file", "n1", 1, time.Now(), &reconcile.ItemsError{Msg: "motd: disk full", Items: []string{"motd"}})
	if got := e.evaluate(time.Now()); len(got) != 2 || got[key(KindObjectOutdated, "n1")].Message == "" {
		t.Fatalf("another file did not get there: %+v", got)
	}
	e.Reconcile.Record("node_file", "n1", 1, time.Now(), &reconcile.ItemsError{Msg: "lb.o: disk full", Items: []string{"lb.o"}})
	if got := e.evaluate(time.Now()); len(got) != 1 || got[reconcileKey("n1", "node_file")].Message == "" {
		t.Fatalf("the file did not get there: %+v", got)
	}
	e.Reconcile.Record("node_file", "n1", 1, time.Now(), errors.New("not confirmed"))
	if got := e.evaluate(time.Now()); len(got) != 1 || got[reconcileKey("n1", "node_file")].Message == "" {
		t.Fatalf("the file may not have got there: %+v", got)
	}
}

// One node tries a new object under the same name, as it is declared to: no alert. The one
// that does not run what it is declared is named.
func TestWorkloadObjectsAreJudgedByTheirDeclaration(t *testing.T) {
	const a, b, object = "aaaaaaaaaaaa", "bbbbbbbbbbbb", "netdp/main=netdp.o"
	e := resourceEnv(t, "w1", "w2")
	declared := map[string]string{"w1": a, "w2": b}
	e.DeclaredObjects = func(_, cn string) map[string]string {
		return map[string]string{object: "sha256:" + declared[cn] + "0000"}
	}
	e.runsObject("w1", object+"@sha256:"+a)
	e.runsObject("w2", object+"@sha256:"+b)
	if got := e.evaluate(time.Now()); len(got) != 0 {
		t.Fatalf("each runs its own: %+v", got)
	}
	declared["w1"] = b
	if got := e.evaluate(time.Now()); len(got) != 1 || got[key(KindObjectOutdated, "w1")].Message == "" {
		t.Fatalf("w1 did not load the new one: %+v", got)
	}
}

// A mismatch ends when the nodes are alike again, whatever other node's stats are old:
// one without objects, or one that last said the same as they do.
func TestObjectMismatchEndsWithAStaleNode(t *testing.T) {
	const a, b = "aaaaaaaaaaaa", "bbbbbbbbbbbb"
	e := resourceEnv(t, "n1", "n2", "dns", "n3")
	e.Stat.Set("dns", &pbstat.StatBatch{Stats: []*pbstat.Stats{{}}})
	e.runs("n3", a)
	time.Sleep(20 * time.Millisecond)
	e.runs("n1", a)
	e.runs("n2", b)
	mismatch := func() bool {
		return slices.ContainsFunc(e.Active(), func(al Alert) bool { return al.Kind == KindObjectMismatch })
	}
	// By this clock the stats of dns and n3 are too old, and those of n1 and n2 are not.
	now := e.Stat.ReceivedAt("n1").Add(statMaxAge)
	if e.tick(now); !mismatch() {
		t.Fatalf("n1 and n2 differ: %+v", e.Active())
	}
	e.runs("n2", a)
	if e.tick(now); mismatch() {
		t.Fatalf("n1 and n2 are alike again: %+v", e.Active())
	}
}

// A node that refused the new object has a reconcile_error that says so, and no alert that
// it differs from the others.
func TestNoObjectMismatchWithARefusedObject(t *testing.T) {
	const a, b, object = "aaaaaaaaaaaa", "bbbbbbbbbbbb", "netdp/main=netdp.o"
	for _, resource := range []string{"dp_object", "workload_netdp_object"} {
		e := resourceEnv(t, "w1", "w2")
		e.runsObject("w1", object+"@sha256:"+a)
		e.runsObject("w2", object+"@sha256:"+b)
		e.Reconcile.Record("mtu", "w1", 1, time.Now(), errors.New("another resource"))
		if got := e.evaluate(time.Now()); got[key(KindObjectMismatch, object)].Message == "" {
			t.Fatalf("they differ: %+v", got)
		}
		e.Reconcile.Record("mtu", "w1", 2, time.Now(), nil)
		e.Reconcile.Record(resource, "w1", 1, time.Now(), errors.New("verifier says no"))
		if got := e.evaluate(time.Now()); len(got) != 1 || got[reconcileKey("w1", resource)].Message == "" {
			t.Fatalf("%s refused: %+v", resource, got)
		}
	}
}

// A trial that nobody confirmed is an alert until the node is on another attempt; stats that
// stop coming do not end it.
func TestObjectReverted(t *testing.T) {
	e := resourceEnv(t, "w1")
	reports := func(trials ...string) {
		e.Stat.Set("w1", &pbstat.StatBatch{Stats: []*pbstat.Stats{{DpObject: &pbstat.DpObjectStat{ObjectTrials: &pbstat.StringList{Items: trials}}}}})
	}
	at := func(now time.Time) Alert {
		e.tick(now)
		for _, a := range e.Active() {
			if a.Kind == KindObjectReverted {
				return a
			}
		}
		return Alert{}
	}
	reports("netdp netdp@7 pending deadline=2026-01-02T03:04:05Z")
	if a := at(time.Now()); a.Kind != "" {
		t.Fatalf("a pending trial: %+v", a)
	}
	reports("netdp netdp@7 reverted deadline=2026-01-02T03:04:05Z")
	if a := at(time.Now()); a.Node != "w1" || !strings.Contains(a.Message, "netdp@7") {
		t.Fatalf("a reverted trial: %+v", a)
	}
	if a := at(time.Now().Add(time.Hour)); a.Kind == "" {
		t.Fatal("the alert ended with the stats")
	}
	reports("netdp netdp@8 pending deadline=2026-01-02T03:04:05Z")
	if a := at(time.Now()); a.Kind != "" {
		t.Fatalf("a new attempt: %+v", a)
	}
}

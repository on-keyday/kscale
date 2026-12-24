package alert

import (
	"errors"
	"strings"
	"testing"
	"time"

	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
)

func (e *Evaluator) runs(cn, sum string, refused ...string) {
	st := &pbstat.DpObjectStat{LoadedObjects: &pbstat.StringList{Items: []string{"balancer/lb=lb.o@sha256:" + sum}}}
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
	e.BalancerFiles = func(_, cn string) map[string]string {
		return map[string]string{"lb.o": "sha256:" + declared[cn] + "0000"}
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
			e.BalancerFiles = func(string, string) map[string]string { return map[string]string{"lb.o": "sha256:" + a + "0000"} }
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
	e.BalancerFiles = func(dpType, cn string) map[string]string {
		if dpType != "l4lb" || cn != "n1" {
			t.Errorf("asked for %s %s", dpType, cn)
		}
		return map[string]string{"lb.o": "sha256:" + b + "0000"}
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
	e.Reconcile.Record("node_file", "n1", 1, time.Now(), errors.New("disk full"))
	if got := e.evaluate(time.Now()); len(got) != 1 || got[reconcileKey("n1", "node_file")].Message == "" {
		t.Fatalf("the file did not get there: %+v", got)
	}
}

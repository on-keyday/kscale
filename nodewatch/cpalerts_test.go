package nodewatch

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/alert"
)

func alertFindings(t *testing.T, alerts string, more map[string]string) []Finding {
	t.Helper()
	results := map[string]string{"alert_list": `{"items":[` + alerts + `]}`}
	for k, v := range more {
		results[k] = v
	}
	return CheckRules(context.Background(), fakeCaller(results, nil))
}

func wantKeys(t *testing.T, got []Finding, want ...string) {
	t.Helper()
	if g, w := strings.Join(findingKeys(got), ","), strings.Join(want, ","); g != w {
		t.Fatalf("keys = %s, want %s", g, w)
	}
}

func TestAlertKindsMatchTheEvaluator(t *testing.T) {
	for got, want := range map[string]string{
		alertAppError: alert.KindAppError, alertUndeclaredNode: alert.KindUndeclaredNode,
		alertReconcileError: alert.KindReconcileError, alertResourceHigh: alert.KindResourceHigh,
		alertMemoryLow: alert.KindMemoryLow, alertDiskLow: alert.KindDiskLow, alertCritical: alert.SevCritical,
		alertStatsStale: alert.KindStatsStale, alertClockOffset: alert.KindClockOffset, alertClockUnsynced: alert.KindClockUnsynced,
		alertObjectMismatch: alert.KindObjectMismatch, alertObjectOutdated: alert.KindObjectOutdated,
	} {
		if got != want {
			t.Errorf("%q, the evaluator has %q", got, want)
		}
	}
}

// An alert keeps its key while its message and age change, and a warning that becomes
// critical is a finding that got worse. A kind nobody listed here is reported too.
func TestAlertsAreFindings(t *testing.T) {
	first := alertFindings(t, `{"kind":"cert_expiring","severity":"warning","node":"s1.l4lb","message":"cert expires in 7h0m0s","age":"0s"},
		{"kind":"new_kind","severity":"warning","node":"x","message":"m","age":"1s"}`, nil)
	wantKeys(t, first, "alert:cert_expiring:s1.l4lb", "alert:new_kind:x")
	if !strings.Contains(first[0].Text, "expires in 7h") || first[0].Level != 0 {
		t.Fatalf("%+v", first[0])
	}
	later := alertFindings(t, `{"kind":"cert_expiring","severity":"critical","node":"s1.l4lb","message":"cert expires in 2h0m0s","age":"5h0m0s"}`, nil)
	wantKeys(t, later, "alert:cert_expiring:s1.l4lb")
	if later[0].Level <= first[0].Level {
		t.Fatalf("critical has level %d", later[0].Level)
	}
}

func TestAlertListFailureIsFinding(t *testing.T) {
	got := CheckRules(context.Background(), fakeCaller(nil, map[string]error{"alert_list": errors.New("denied")}))
	wantKeys(t, got, "check:alert_list")
}

func TestAlertListIsARuleTool(t *testing.T) {
	names := map[string]bool{}
	for _, tool := range ReadTools(nil, RuleTools) {
		names[tool.Name()] = true
	}
	for _, want := range RuleTools {
		if !names[want] {
			t.Errorf("%s is no read tool", want)
		}
	}
	if !names["alert_list"] {
		t.Error("alert_list is not available to the rules")
	}
}

// What comes and goes by itself has to last; the rest, and what is critical, does not wait.
func TestAlertsSettle(t *testing.T) {
	for _, c := range []struct {
		kind, sev, age string
		settling       bool
	}{
		{"resource_high", "warning", "14m59s", true},
		{"resource_high", "warning", "15m0s", false},
		{"memory_low", "warning", "14m59s", true},
		{"memory_low", "critical", "0s", false},
		{"memory_low", "warning", "?", false},
		{"reconcile_error", "warning", "4m59s", true},
		{"reconcile_error", "warning", "5m0s", false},
		{"disk_low", "warning", "0s", false},
		{"clock_offset", "warning", "4m59s", true},
		{"clock_offset", "warning", "5m0s", false},
		{"clock_offset", "critical", "0s", false},
		{"clock_unsynced", "warning", "14m59s", true},
		{"clock_unsynced", "warning", "15m0s", false},
		{"container_runtime", "warning", "4m59s", true},
		{"container_runtime", "warning", "5m0s", false},
		{"volume_files_left", "warning", "4m59s", true},
		{"volume_files_left", "warning", "5m0s", false},
		{"vip_not_taken", "warning", "4m59s", true},
		{"vip_not_taken", "warning", "5m0s", false},
		{"object_mismatch", "warning", "14m59s", true},
		{"object_mismatch", "warning", "15m0s", false},
		{"object_outdated", "warning", "14m59s", true},
		{"object_outdated", "warning", "15m0s", false},
	} {
		got := alertFindings(t, `{"kind":"`+c.kind+`","severity":"`+c.sev+`","node":"s1.dns","message":"r: m","age":"`+c.age+`"}`, nil)
		if len(got) != 1 || got[0].Settling != c.settling {
			t.Errorf("%+v: %+v", c, got)
		}
	}
}

// passes runs one pass per set of tool results and returns the notices of each.
func passes(t *testing.T, sets ...map[string]string) [][]Notice {
	t.Helper()
	sink := &recordSink{}
	m, _ := newTestMonitor(errModel{}, nil, sink)
	var out [][]Notice
	for _, s := range sets {
		sink.got = nil
		m.Rules = fakeCaller(s, nil)
		_ = m.RunPass(context.Background())
		out = append(out, sink.got)
	}
	return out
}

// A settling alert is not told; once told, its age starting anew (the control plane was
// restarted) neither resolves it nor tells it again.
func TestAlertAgeStartsAnew(t *testing.T) {
	aged := func(age string) map[string]string {
		return map[string]string{"alert_list": `{"items":[{"kind":"memory_low","severity":"warning","node":"s1.dns","message":"m","age":"` + age + `"}]}`}
	}
	got := passes(t, aged("1m0s"), aged("20m0s"), aged("1m0s"), aged("20m0s"), nil)
	for i, want := range []int{0, 1, 0, 0, 1} {
		if len(got[i]) != want {
			t.Errorf("pass %d: %+v, want %d notices", i, got[i], want)
		}
	}
}

// The reason of a drift is told with it at once, or, when the push starts to fail later,
// in one more notice; also when the drift's own line is long.
func TestReasonOfAToldDriftIsTold(t *testing.T) {
	const fails = `{"items":[{"kind":"reconcile_error","severity":"warning","node":"s1","message":"container: no such secret","age":"1s"}]}`
	for _, detail := range []string{"+missing", strings.Repeat("long ", 60)} {
		drift := map[string]string{"container_diff": `{"entries":["s1 web: ` + detail + `"]}`}
		both := map[string]string{"container_diff": drift["container_diff"], "alert_list": fails}
		for name, sets := range map[string][]map[string]string{"together": {both, both}, "later": {drift, both, both}} {
			got := passes(t, sets...)
			reasonAt := len(sets) - 2
			if n := got[reasonAt]; len(n) != 1 || !strings.Contains(n[0].Text, "no such secret") {
				t.Errorf("%s: %+v, want the reason", name, n)
			}
			if n := got[reasonAt+1]; len(n) != 0 {
				t.Errorf("%s: told twice: %+v", name, n)
			}
		}
	}
}

// An alert is up to half a minute old: what the rules just read goes before it.
func TestStaleAlertDoesNotOverrideTheRules(t *testing.T) {
	wantKeys(t, alertFindings(t, `
		{"kind":"app_error","severity":"critical","node":"s1","message":"m","age":"1h0m0s"},
		{"kind":"undeclared_node","severity":"warning","node":"s1","message":"m","age":"1h0m0s"}`,
		map[string]string{
			"node_list":          `{"items":[{"common_name":"s1","app_status":"Running"}]}`,
			"expected_node_list": `{"items":[{"common_name":"s1","revision":1,"declared":true}]}`,
		}))
}

// An event a rule has found is one finding, under the rule's key.
func TestAlertsDoNotRepeatRuleFindings(t *testing.T) {
	got := alertFindings(t, `
		{"kind":"app_error","severity":"critical","node":"s1.l4lb","message":"dataplane app is in Error state","age":"1h0m0s"},
		{"kind":"undeclared_node","severity":"warning","node":"s2.dns","message":"m","age":"1h0m0s"},
		{"kind":"undeclared_node","severity":"warning","node":"gone.dns","message":"m","age":"1h0m0s"},
		{"kind":"reconcile_error","severity":"warning","node":"s1.workload","message":"container: no such secret","age":"1h0m0s"},
		{"kind":"reconcile_error","severity":"warning","node":"s1.workload","message":"node_file: read-only","age":"1h0m0s"},
		{"kind":"reconcile_error","severity":"warning","node":"s1.work","message":"container: other node","age":"1h0m0s"},
		{"kind":"reconcile_error","severity":"warning","node":"s3.dns","message":"node_run: start blocked","age":"1h0m0s"}`,
		map[string]string{
			"node_list":          `{"items":[{"common_name":"s1.l4lb","app_status":"Error"},{"common_name":"s2.dns","app_status":"Running"},{"common_name":"s3.dns","app_status":"Stopped"}]}`,
			"expected_node_list": `{"items":[{"common_name":"s1.l4lb","revision":1,"declared":true},{"common_name":"s3.dns","revision":1,"declared":true,"desired_run":"running"}]}`,
			"container_diff":     `{"entries":["s1.workload web: +missing","s1.workload db: +missing"]}`,
		})
	wantKeys(t, got, "alert:reconcile_error:s1.work:container", "alert:reconcile_error:s1.workload:node_file",
		"container:s1.workload db", "container:s1.workload web",
		"node:s1.l4lb", "node:s3.dns", "undeclared:gone.dns", "undeclared:s2.dns")
	if f, _ := findByKey(got, "node:s3.dns"); !strings.Contains(f.Text, "is Stopped (node_run: start blocked)") {
		t.Errorf("the reason is not told: %q", f.Text)
	}
}

// Without the rule's own source, the alert is what tells it, under the same key.
func TestAlertStandsInForAFailedRule(t *testing.T) {
	got := CheckRules(context.Background(), fakeCaller(map[string]string{
		"alert_list": `{"items":[{"kind":"app_error","severity":"critical","node":"s1","message":"m","age":"1s"}]}`,
	}, map[string]error{"node_list": errors.New("timeout")}))
	wantKeys(t, got, "check:node_list", "node:s1")
}

// The agents of one machine report the same disk: one finding, the worst of them.
func TestHostAlertsAreOnePerMachine(t *testing.T) {
	got := alertFindings(t, `
		{"kind":"disk_low","severity":"warning","node":"s1.dns.dp","message":"disk /: a","age":"1s"},
		{"kind":"disk_low","severity":"critical","node":"s1.l4lb.dp","message":"disk /: b","age":"1s"},
		{"kind":"disk_low","severity":"warning","node":"s2.dns.dp","message":"disk /: c","age":"1s"}`, nil)
	wantKeys(t, got, "alert:disk_low:s1", "alert:disk_low:s2")
	if got[0].Level != 1 || !strings.Contains(got[0].Text, "disk /: b") {
		t.Fatalf("%+v", got[0])
	}
}

// Every kind about the machine is one finding per machine: the clock's too, which is about
// the host and not about the node that happened to read it.
func TestEveryHostAlertKindIsOnePerMachine(t *testing.T) {
	for _, kind := range []string{alertResourceHigh, alertMemoryLow, alertDiskLow, alertClockOffset, alertClockUnsynced} {
		got := alertFindings(t, `{"kind":"`+kind+`","severity":"warning","node":"s1.dns.dp","message":"m","age":"1h0m0s"},
			{"kind":"`+kind+`","severity":"warning","node":"s1.l4lb.dp","message":"m","age":"1h0m0s"}`, nil)
		wantKeys(t, got, "alert:"+kind+":s1")
	}
}

// A long message is cut between words: part of an address would not be redacted.
func TestLongAlertIsCutBetweenWords(t *testing.T) {
	msg := "push: " + strings.Repeat("203.0.113.77 ", 40)
	got := alertFindings(t, `{"kind":"k","severity":"warning","node":"n","message":"`+msg+`","age":"1s"}`, nil)
	text := got[0].Text
	if len(text) > maxAlertText || !strings.HasSuffix(text, "203.0.113.77 …") {
		t.Fatalf("%d bytes: %q", len(text), text)
	}
}

// What uses the disk is at the end of a disk_low: long names stay in the notice while it has
// room, and do not fold other findings away when it has none.
func TestDiskLowNamesWhatUsesTheDisk(t *testing.T) {
	name := strings.Repeat("n", 62)
	msg := "disk /: 4.0 GiB of 100.0 GiB available (4.0%); largest: deleted volume " + name + "1 1000.0 GiB, deleted volume " + name + "2 1000.0 GiB, deleted volume " + name + "3 1000.0 GiB"
	got := alertFindings(t, `{"kind":"disk_low","severity":"critical","node":"node1.workload.dp.system.kscale.local","message":"`+msg+`","age":"1s"}`, nil)
	if !strings.HasSuffix(got[0].Text, name+"3 1000.0 GiB") {
		t.Fatalf("%q", got[0].Text)
	}
	now := time.Now()
	if n := NewAlerter().Plan(now, got); !strings.Contains(n[0].Text, name+"3 1000.0 GiB") {
		t.Errorf("%q", n[0].Text)
	}
	for _, k := range []string{"a", "b", "c"} {
		got = append(got, Finding{Key: k, Text: k + strings.Repeat(" word", 34)})
	}
	n := NewAlerter().Plan(now, got)
	if text := n[0].Text; len(text) > MaxNoticeBytes || strings.Contains(text, "more") || !strings.Contains(text, "disk_low on node1") || !strings.Contains(text, "+ c word") {
		t.Errorf("%d bytes: %q", len(text), text)
	}
}

// The alert reaches the notice, not only the findings.
func TestMonitorPassSendsAlert(t *testing.T) {
	sink := &recordSink{}
	m, _ := newTestMonitor(errModel{}, map[string]string{
		"alert_list": `{"items":[{"kind":"cert_expiring","severity":"warning","node":"s1","message":"cert expires in 7h0m0s","age":"1s"}]}`}, sink)
	_ = m.RunPass(context.Background())
	_ = m.RunPass(context.Background())
	if len(sink.got) != 1 || !strings.Contains(sink.got[0].Text, "cert_expiring on s1") {
		t.Fatalf("notices: %+v", sink.got)
	}
}

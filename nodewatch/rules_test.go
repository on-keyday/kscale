package nodewatch

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// fakeCaller answers rule tool calls from a map; a missing tool returns "{}", an
// entry in errs fails the call.
func fakeCaller(results map[string]string, errs map[string]error) ToolCaller {
	return func(ctx context.Context, tool string) (string, error) {
		if err, ok := errs[tool]; ok {
			return "", err
		}
		if r, ok := results[tool]; ok {
			return r, nil
		}
		return "{}", nil
	}
}

func findingKeys(fs []Finding) []string {
	var ks []string
	for _, f := range fs {
		ks = append(ks, f.Key)
	}
	return ks
}

func findByKey(fs []Finding, key string) (Finding, bool) {
	for _, f := range fs {
		if f.Key == key {
			return f, true
		}
	}
	return Finding{}, false
}

func TestRulesAllHealthyHasNoFindings(t *testing.T) {
	got := CheckRules(context.Background(), fakeCaller(map[string]string{
		"node_list": `{"items":[{"common_name":"s1.popcache","app_status":"Running"}]}`,
		"vip_list":  `{"items":[{"vip":"192.0.2.10","applied_on":["s3.l4lb"]}]}`,
	}, nil))
	if len(got) != 0 {
		t.Fatalf("want no findings, got %v", got)
	}
}

func TestRulesNodeNotConnectedOrError(t *testing.T) {
	got := CheckRules(context.Background(), fakeCaller(map[string]string{
		"node_list": `{"items":[
			{"common_name":"s1.popcache","app_status":"Running"},
			{"common_name":"s2.popcache","app_status":"NotConnected"},
			{"common_name":"s3.l4lb","app_status":"Error"}]}`,
	}, nil))
	want := []string{"node:s2.popcache", "node:s3.l4lb"}
	if strings.Join(findingKeys(got), ",") != strings.Join(want, ",") {
		t.Fatalf("keys = %v, want %v", findingKeys(got), want)
	}
	f, _ := findByKey(got, "node:s2.popcache")
	if !strings.Contains(f.Text, "NotConnected") {
		t.Fatalf("text %q should name the status", f.Text)
	}
}

// A connected node that is Stopped is an anomaly only when its declared run-state is
// "running"; an unmanaged ("") or desired-stopped node is stopped on purpose.
func TestRulesStoppedNodeOnlyWhenDesiredRunning(t *testing.T) {
	got := CheckRules(context.Background(), fakeCaller(map[string]string{
		"node_list": `{"items":[
			{"common_name":"a","app_status":"Stopped"},
			{"common_name":"b","app_status":"Stopped"},
			{"common_name":"c","app_status":"Stopped"}]}`,
		"expected_node_list": `{"items":[
			{"common_name":"a","desired_run":"running"},
			{"common_name":"b","desired_run":"stopped"},
			{"common_name":"c"}]}`,
	}, nil))
	if strings.Join(findingKeys(got), ",") != "node:a" {
		t.Fatalf("keys = %v, want [node:a]", findingKeys(got))
	}
}

// Diff lines are "<subject>: <detail>"; the key is the subject only, because the
// detail carries values that change every pass (e.g. "retry in 12s").
func TestRulesDiffEntriesKeyedBySubject(t *testing.T) {
	got := CheckRules(context.Background(), fakeCaller(map[string]string{
		"container_diff": `{"entries":["s1.workload web: +missing (desired, not present; pull of x failed: boom, retry in 12s)"]}`,
		"wasm_diff":      `{"entries":["s1.popcache module 1: -extra (attached, not desired)"]}`,
		"open_port_diff": `{"entries":["s3.router open_port: add=[443/tcp]"]}`,
	}, nil))
	want := []string{"container:s1.workload web", "open_port:s3.router open_port", "wasm:s1.popcache module 1"}
	if strings.Join(findingKeys(got), ",") != strings.Join(want, ",") {
		t.Fatalf("keys = %v, want %v", findingKeys(got), want)
	}
	f, _ := findByKey(got, "container:s1.workload web")
	if !strings.Contains(f.Text, "retry in 12s") {
		t.Fatalf("text %q should carry the detail", f.Text)
	}
}

// A container's use of disk is a finding of its own, by its reason: while it stays, another
// drift of the container, or a use that turns out too large, is new.
func TestRulesDiskUseHasItsOwnKey(t *testing.T) {
	keys := func(entries string) string {
		return strings.Join(findingKeys(CheckRules(context.Background(), fakeCaller(map[string]string{
			"container_diff": `{"entries":[` + entries + `]}`}, nil))), ",")
	}
	const unknown, over, missing = `"s1.w web disk: Disk/DiskUseUnknown: E: E"`, `"s1.w web disk: Disk/QuotaExceeded: uses 7 bytes"`, `"s1.w web: +missing (desired, not present)"`
	for entries, want := range map[string]string{
		unknown:              "container_disk:s1.w web disk DiskUseUnknown",
		over:                 "container_disk:s1.w web disk QuotaExceeded",
		missing + "," + over: "container:s1.w web,container_disk:s1.w web disk QuotaExceeded",
	} {
		if got := keys(entries); got != want {
			t.Errorf("%s: keys = %s, want %s", entries, got, want)
		}
	}
}

func TestRulesDiffEntryWithoutSeparatorUsesWholeLine(t *testing.T) {
	got := CheckRules(context.Background(), fakeCaller(map[string]string{
		"container_diff": `{"entries":["something odd"]}`,
	}, nil))
	if strings.Join(findingKeys(got), ",") != "container:something odd" {
		t.Fatalf("keys = %v", findingKeys(got))
	}
}

func TestRulesVIPAppliedNowhere(t *testing.T) {
	got := CheckRules(context.Background(), fakeCaller(map[string]string{
		"vip_list": `{"items":[{"vip":"192.0.2.10","applied_on":["s3.l4lb"]},{"vip":"192.0.2.11"},{"vip":"192.0.2.12","dns_withheld":"on standby"}]}`,
	}, nil))
	if strings.Join(findingKeys(got), ",") != "vip:192.0.2.11" {
		t.Fatalf("keys = %v, want [vip:192.0.2.11]", findingKeys(got))
	}
}

// A check that cannot run is itself a finding: silently treating it as healthy
// would hide exactly the outages (CP unreachable, policy change) that matter.
func TestRulesFailedOrUnparseableCheckIsFinding(t *testing.T) {
	got := CheckRules(context.Background(), fakeCaller(map[string]string{
		"vip_list": `not json`,
	}, map[string]error{
		"node_list": errors.New("permission denied"),
	}))
	want := []string{"check:node_list", "check:vip_list"}
	if strings.Join(findingKeys(got), ",") != strings.Join(want, ",") {
		t.Fatalf("keys = %v, want %v", findingKeys(got), want)
	}
	f, _ := findByKey(got, "check:node_list")
	if !strings.Contains(f.Text, "permission denied") {
		t.Fatalf("text %q should carry the error", f.Text)
	}
}

// expected_node_list failing must not hide node findings that need no declaration.
func TestRulesExpectedNodeFailureKeepsNodeRule(t *testing.T) {
	got := CheckRules(context.Background(), fakeCaller(map[string]string{
		"node_list": `{"items":[{"common_name":"s2","app_status":"NotConnected"}]}`,
	}, map[string]error{
		"expected_node_list": errors.New("timeout"),
	}))
	want := []string{"check:expected_node_list", "node:s2"}
	if strings.Join(findingKeys(got), ",") != strings.Join(want, ",") {
		t.Fatalf("keys = %v, want %v", findingKeys(got), want)
	}
}

// TestCheckRulesDrainForgotten: a healthy node in maintenance is a finding once it has
// been for drainForgotten, not before; one that is down has its node finding, which
// says it is in maintenance.
func TestCheckRulesDrainForgotten(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	call := fakeCaller(map[string]string{
		"node_list": `{"items":[
			{"common_name":"s1","app_status":"Running","drained_at":"2026-01-02T03:04:05Z"},
			{"common_name":"s2","app_status":"NotConnected","drained_at":"2026-01-02T03:04:05Z"},
			{"common_name":"s3","app_status":"Running"}]}`}, nil)
	texts := func(now time.Time) string {
		var out []string
		for _, f := range checkRules(context.Background(), call, now) {
			if strings.HasPrefix(f.Key, "node:") || strings.HasPrefix(f.Key, "drain:") {
				out = append(out, f.Key+" "+f.Text)
			}
		}
		return strings.Join(out, "\n")
	}
	const down = "node:s2 node s2 is NotConnected (in maintenance since 2026-01-02T03:04:05Z)"
	if got := texts(at.Add(drainForgotten - time.Second)); got != down {
		t.Errorf("before:\n%s", got)
	}
	if got, want := texts(at.Add(drainForgotten)), "drain:s1 node s1 is still in maintenance, since 2026-01-02T03:04:05Z (node undrain ends it)\n"+down; got != want {
		t.Errorf("after:\n%s", got)
	}
}

// A connected node the inventory does not have is a finding of its own. The entry that
// node drain makes for an undeclared node does not declare it.
func TestRulesUndeclaredNode(t *testing.T) {
	const nodes = `{"items":[
		{"common_name":"known","app_status":"Running"},
		{"common_name":"retired","app_status":"Running"},
		{"common_name":"broken","app_status":"Error"},
		{"common_name":"drained","app_status":"Running"},
		{"common_name":"adopted","app_status":"Running"},
		{"common_name":"away","app_status":"NotConnected"}]}`
	const drainOnly = `{"common_name":"drained","revision":7,"drain_entry_revision":7}`
	for _, c := range []struct {
		name, expected string
		err            error
		want           string
	}{
		{"inventory", `{"items":[{"common_name":"known","revision":3},{"common_name":"adopted","revision":9,"drain_entry_revision":7},` + drainOnly + `]}`, nil,
			"node:away,node:broken,undeclared:broken,undeclared:drained,undeclared:retired"},
		{"no inventory", `{}`, nil, "node:away,node:broken"},
		{"no inventory, one drained", `{"items":[` + drainOnly + `]}`, nil, "node:away,node:broken"},
		{"only entries node start made", `{"items":[{"common_name":"known","revision":3,"desired_run":"running"},` + drainOnly + `]}`, nil,
			"node:away,node:broken"},
		{"applied, then started", `{"items":[{"common_name":"known","revision":3,"desired_run":"running","declared":true}]}`, nil,
			"node:away,node:broken,undeclared:adopted,undeclared:broken,undeclared:drained,undeclared:retired"},
		{"inventory unreadable", ``, errors.New("timeout"), "check:expected_node_list,node:away,node:broken"},
	} {
		errs := map[string]error{}
		if c.err != nil {
			errs["expected_node_list"] = c.err
		}
		got := CheckRules(context.Background(), fakeCaller(map[string]string{"node_list": nodes, "expected_node_list": c.expected}, errs))
		if keys := strings.Join(findingKeys(got), ","); keys != c.want {
			t.Errorf("%s: keys = %s, want %s", c.name, keys, c.want)
		}
	}
}

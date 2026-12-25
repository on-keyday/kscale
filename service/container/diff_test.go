package container

import (
	"strings"
	"testing"
	"time"

	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/reconcile"
)

func TestPullNote(t *testing.T) {
	if got := pullNote(&pb.WorkloadServiceContainerStatus{PullState: "PULLING", PullImage: "a:1"}); got != "pulling a:1" {
		t.Fatalf("pulling note = %q", got)
	}
	failed := &pb.WorkloadServiceContainerStatus{
		PullState: "FAILED", PullImage: "a:1", PullError: "registry down",
		PullRetryAtUnixMs: time.Now().Add(42 * time.Second).UnixMilli(),
	}
	got := pullNote(failed)
	if !strings.HasPrefix(got, "pull of a:1 failed: registry down, retry in ") || !strings.HasSuffix(got, "s") {
		t.Fatalf("failed note = %q", got)
	}
	failed.PullRetryAtUnixMs = time.Now().Add(-time.Minute).UnixMilli() // already due: never negative
	if got := pullNote(failed); !strings.HasSuffix(got, "retry in 0s") {
		t.Fatalf("overdue retry note = %q", got)
	}
}

func TestLimitsNotes(t *testing.T) {
	desired := &pbaccess.ResourceContainerActionGetResponseDTO{CpuLimitMillicores: 500, MemoryLimitBytes: 64 << 20}
	inForce := &pb.WorkloadServiceContainerStatus{State: "RUNNING", CpuQuota: 50_000, CpuPeriod: 100_000, MemoryLimitBytes: 64 << 20}
	if got := limitsNotes(desired, inForce); len(got) != 0 {
		t.Fatalf("limits in force reported as drift: %v", got)
	}
	// An agent that predates limits reports none.
	old := &pb.WorkloadServiceContainerStatus{State: "RUNNING"}
	got := strings.Join(limitsNotes(desired, old), " ")
	if got != "limits desired=cpu=500m memory=67108864 pids=none actual=none" {
		t.Fatalf("old-agent note = %q", got)
	}
	refused := &pb.WorkloadServiceContainerStatus{State: "RUNNING", LimitsError: "update limits: not supported"}
	got = strings.Join(limitsNotes(desired, refused), " ")
	if !strings.HasSuffix(got, "(limits: update limits: not supported)") {
		t.Fatalf("refused note = %q", got)
	}
	// The agent reports what the kernel has, not what the runtime was asked for.
	got = strings.Join(limitsNotes(&pbaccess.ResourceContainerActionGetResponseDTO{PidsLimit: 512}, &pb.WorkloadServiceContainerStatus{State: "RUNNING", PidsLimit: 9000}), " ")
	if got != "limits desired=cpu=none memory=none pids=512 actual=cpu=none memory=none pids=9000" {
		t.Fatalf("pids note = %q", got)
	}
	// No limits declared, none in force: nothing to report.
	if got := limitsNotes(&pbaccess.ResourceContainerActionGetResponseDTO{}, old); len(got) != 0 {
		t.Fatalf("unlimited container reported: %v", got)
	}
}

func TestExitNote(t *testing.T) {
	if got := exitNote(&pb.WorkloadServiceContainerStatus{State: "EXITED"}); got != "" {
		t.Fatalf("no exit reported, note = %q", got)
	}
	looping := &pb.WorkloadServiceContainerStatus{
		State: "EXITED", LastExitCode: 3, LastExitReason: "Error", LastFinishedAtUnixMs: time.Now().UnixMilli(),
		RestartCount: 2, RestartAtUnixMs: time.Now().Add(37 * time.Second).UnixMilli(),
	}
	if got := exitNote(looping); !strings.HasPrefix(got, "exit 3 Error, restarts=2, restart in ") {
		t.Fatalf("crash-loop note = %q", got)
	}
	done := &pb.WorkloadServiceContainerStatus{State: "EXITED", LastFinishedAtUnixMs: 1, LastExitReason: "Completed"}
	if got := exitNote(done); got != "exit 0 Completed" {
		t.Fatalf("completed note = %q", got)
	}
}

// A container that uses a field the node's agent reports it does not know
// shows as withheld with the fields named, whether or not the node still runs
// it; one that uses none of them is compared as before. With an agent that
// knows every field, or one without Features, the same containers are
// compared as before.
func TestNodeDiffShowsWithheld(t *testing.T) {
	desired := map[string]*pbaccess.ResourceContainerActionGetResponseDTO{
		"limited": {Name: "limited", Image: "img", MemoryLimitBytes: 64 << 20},
		"secret":  {Name: "secret", Image: "img", SecretEnv: []string{"K=s"}},
		"plain":   {Name: "plain", Image: "img"},
	}
	running := []*pb.WorkloadServiceContainerStatus{
		{Name: "limited", ContainerId: "c1", Image: "img", State: "RUNNING"}, // started before the push withheld it
		{Name: "plain", ContainerId: "c2", Image: "img", State: "RUNNING"},
	}
	older := reconcile.ContainerSpecFields{} // an agent that reports fields 1-16
	for n := uint64(1); n <= 16; n++ {
		older[n] = true
	}
	got := nodeDiff("n", desired, running, older)
	want := []string{
		"n limited: withheld (the node's workload agent does not support memory_limit_bytes; update the agent)",
		"n secret: withheld (the node's workload agent does not support secret_env; update the agent)",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("older agent diff:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	got = nodeDiff("n", desired, running, reconcile.AllContainerSpecFields())
	want = []string{
		"n limited: limits desired=cpu=none memory=67108864 pids=none actual=none",
		"n secret: +missing (desired, not present)",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("current agent diff:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// An agent without Features is compared as before: it applies 15-20.
	if legacy := nodeDiff("n", desired, running, reconcile.LegacyContainerSpecFields()); strings.Join(legacy, "\n") != strings.Join(want, "\n") {
		t.Fatalf("pre-Features agent diff:\n%s\nwant:\n%s", strings.Join(legacy, "\n"), strings.Join(want, "\n"))
	}
}

func TestNodeDiffShowsUpdates(t *testing.T) {
	desired := map[string]*pbaccess.ResourceContainerActionGetResponseDTO{
		"waiting": {Name: "waiting", Image: "web:2"},
		"back":    {Name: "back", Image: "web:2"}, "failed": {Name: "failed", Image: "web:2"}, "uncreated": {Name: "uncreated", Image: "web:2"},
	}
	got := nodeDiff("n", desired, []*pb.WorkloadServiceContainerStatus{
		{Name: "back", ContainerId: "c1", Image: "web:1", State: "RUNNING", UpdateState: "ROLLED_BACK", UpdateReason: "R"},
		{Name: "failed", ContainerId: "c2", Image: "web:2", State: "EXITED", UpdateState: "FAILED", UpdateReason: "R"},
		{Name: "uncreated", UpdateState: "PENDING", UpdateDeadlineUnixMs: 1},
		{Name: "waiting", ContainerId: "c3", Image: "web:1", State: "RUNNING", UpdateState: "PENDING", UpdateReason: "not begun: R"},
	}, reconcile.AllContainerSpecFields())
	want := []string{
		"n back: image desired=web:2 actual=web:1 (update rolled back to the last healthy declaration: R)",
		"n failed: state=EXITED (update failed: R)",
		"n uncreated: +missing (desired, not present; update not healthy yet, fails in 0s)",
		"n waiting: image desired=web:2 actual=web:1 (update not begun: R)",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("diff:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// Each problem a node reports is in the container's line, whatever the rest of the
// line says; one that the update's note already tells is not told twice.
func TestNodeDiffShowsProblems(t *testing.T) {
	desired := map[string]*pbaccess.ResourceContainerActionGetResponseDTO{}
	for _, n := range []string{"local", "missing", "start", "update"} {
		desired[n] = &pbaccess.ResourceContainerActionGetResponseDTO{Name: n, Image: "i"}
	}
	one := func(area, reason, message string) []*pb.WorkloadServiceContainerProblem {
		return []*pb.WorkloadServiceContainerProblem{{Area: area, Reason: reason, Message: message, Failures: 1}}
	}
	missing := one("Container", "CreateFailed", "no device")
	missing[0].Failures, missing[0].SinceUnixMs = 3, time.Now().Add(-time.Minute).UnixMilli()
	got := nodeDiff("n", desired, []*pb.WorkloadServiceContainerStatus{
		{Name: "extra", ContainerId: "c0", State: "RUNNING", Problems: one("Container", "RemoveFailed", "stop: E")},
		{Name: "local", ContainerId: "c1", Image: "i", State: "RUNNING", Problems: one("LocalPorts", "PodNotFenced", "not published: E")},
		{Name: "missing", Problems: missing},
		{Name: "start", ContainerId: "c2", Image: "i", State: "EXITED", LastExitCode: 128, LastExitReason: "StartError", LastFinishedAtUnixMs: 1,
			Problems: one("Container", "StartFailed", "no such file")},
		{Name: "update", ContainerId: "c3", Image: "i", State: "RUNNING", UpdateState: "PENDING", UpdateReason: "not begun: E1",
			Problems: one("Container", "SecretMissing", "E1")},
	}, reconcile.AllContainerSpecFields())
	want := []string{
		"n extra: -extra (present, not desired; Container/RemoveFailed: stop: E)",
		"n local: (LocalPorts/PodNotFenced: not published: E)",
		"n missing: +missing (desired, not present; Container/CreateFailed: no device; failed 3 times in 1m0s)",
		"n start: state=EXITED (exit 128 StartError) (Container/StartFailed: no such file)",
		"n update: (update not begun: E1)",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("diff:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// A node that was sent a container without its DNS names has a line that says so.
func TestDiffEgressNamesOnAnOlderAgent(t *testing.T) {
	st := ran("n1", "r/web:1", "", "")
	st.reported[0].State = "RUNNING"
	diff := func(known reconcile.ContainerSpecFields) []string {
		return nodeDiff("n1", st.desired, st.reported, known)
	}
	st.desired["web"].Egress = []string{"tcp:203.0.113.0/24:443"}
	if got := diff(reconcile.LegacyContainerSpecFields()); len(got) != 0 {
		t.Errorf("without names: %q", got)
	}
	st.desired["web"].Egress = []string{"dns:198.51.100.53", "tcp:api.example.com:443"}
	if got := diff(reconcile.AllContainerSpecFields()); len(got) != 0 {
		t.Errorf("an agent that knows names: %q", got)
	}
	if got := diff(reconcile.LegacyContainerSpecFields()); len(got) != 1 || !strings.HasPrefix(got[0], "n1 web egress: nothing is reachable by DNS name") {
		t.Errorf("an older agent: %q", got)
	}
	st.desired["web"].Egress = []string{"tcp:[2001:db8::/32]:443", "tcp:203.0.113.0/24:443"}
	if got := diff(reconcile.AllContainerSpecFields()); len(got) != 0 {
		t.Errorf("an agent that knows IPv6 destinations: %q", got)
	}
	if got := diff(reconcile.LegacyContainerSpecFields()); len(got) != 1 || !strings.HasPrefix(got[0], "n1 web egress: nothing is reachable over IPv6") {
		t.Errorf("an agent from before IPv6 destinations: %q", got)
	}
}

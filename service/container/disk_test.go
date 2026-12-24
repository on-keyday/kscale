package container

import (
	"errors"
	"slices"
	"strings"
	"testing"

	pb "github.com/on-keyday/kscale/protobuf/proto"
	"github.com/on-keyday/kscale/reconcile"
)

// older is the node with an agent that predates disk_limit_bytes.
func older(st nodeState) nodeState {
	st.known = reconcile.AllContainerSpecFields()
	delete(st.known, 38)
	return st
}

func TestDiskLines(t *testing.T) {
	node := func(name string, change func(*pb.WorkloadServiceContainerStatus)) nodeState {
		st := ran(name, "r/web:1", "", "")
		change(st.reported[0])
		return st
	}
	all := node("n2", func(a *pb.WorkloadServiceContainerStatus) {
		a.WritableLayerBytes, a.WritableLayerMeasuredAtUnixMs = 7, 61000
		a.VolumeUse = []*pb.WorkloadServiceVolumeUse{
			{Name: "data", UsedBytes: 5, MeasuredAtUnixMs: 1000, Error: "E"},
			{Name: "cfg", ReadOnly: true, UsedBytes: 0, MeasuredAtUnixMs: 62000},
			{Name: "new"},
		}
	})
	all.desired["web"].DiskLimitBytes = 9
	failed := node("n1", func(*pb.WorkloadServiceContainerStatus) {})
	failed.err = errors.New("E")
	got := diskLines("web", []nodeState{
		all, failed,
		node("n3", func(a *pb.WorkloadServiceContainerStatus) { a.WritableLayerError = "no answer" }),
		node("n4", func(*pb.WorkloadServiceContainerStatus) {}),
		node("n5", func(a *pb.WorkloadServiceContainerStatus) { a.ContainerId = "" }),
		node("n6", func(a *pb.WorkloadServiceContainerStatus) {
			a.ContainerId, a.VolumeUse = "", []*pb.WorkloadServiceVolumeUse{{Name: "data", UsedBytes: 5, MeasuredAtUnixMs: 1000}}
		}),
		older(node("n7", func(*pb.WorkloadServiceContainerStatus) {})),
	})
	want := []string{
		"n1: ERROR E",
		"n2: writable layer 7, volume data at least 5 (E), volume cfg 0 (read-only), volume new not measured yet; limit 9; measured 1970-01-01T00:00:01Z",
		"n3: writable layer unknown (no answer)",
		"n4: writable layer not measured yet",
		"n6: no container, volume data 5; measured 1970-01-01T00:00:01Z",
		"n7: unknown (the node's workload agent does not measure disk use; update the agent)",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// What a container uses is no drift; more than its limit is, by the agent's problem.
func TestDiffShowsDiskOnlyOverTheLimit(t *testing.T) {
	st := ran("n1", "r/web:1", "", "")
	a := st.reported[0]
	a.WritableLayerBytes, a.WritableLayerMeasuredAtUnixMs = 7, 61000
	if got := diffLines([]nodeState{st}); len(got) != 0 {
		t.Errorf("diff = %q, want none", got)
	}
	a.Problems = []*pb.WorkloadServiceContainerProblem{{Area: "Disk", Reason: "QuotaExceeded", Message: "uses 7 bytes", Failures: 1}}
	if got, want := diffLines([]nodeState{st}), []string{"n1 web disk: Disk/QuotaExceeded: uses 7 bytes"}; !slices.Equal(got, want) {
		t.Errorf("diff = %q, want %q", got, want)
	}
	// Another drift of the container is a line of its own.
	a.State = "EXITED"
	if got, want := diffLines([]nodeState{st}), []string{"n1 web: state=EXITED", "n1 web disk: Disk/QuotaExceeded: uses 7 bytes"}; !slices.Equal(got, want) {
		t.Errorf("diff = %q, want %q", got, want)
	}
	a.ContainerId, a.State = "", ""
	if got, want := diffLines([]nodeState{st}), []string{"n1 web: +missing (desired, not present)", "n1 web disk: Disk/QuotaExceeded: uses 7 bytes"}; !slices.Equal(got, want) {
		t.Errorf("diff = %q, want %q", got, want)
	}
}

// An agent that does not know disk_limit_bytes runs the container, and diff says that
// nobody compares the limit.
func TestDiffShowsDiskLimitThatAnOlderAgentDoesNotCheck(t *testing.T) {
	st := older(ran("n1", "r/web:1", "", ""))
	if got := diffLines([]nodeState{st}); len(got) != 0 {
		t.Errorf("without a limit: %q", got)
	}
	st.desired["web"].DiskLimitBytes = 1 << 20
	want := []string{"n1 web disk: Disk/DiskUseUnknown: disk_limit_bytes 1048576 is not checked: the node's workload agent does not measure disk use; update the agent"}
	if got := diffLines([]nodeState{st}); !slices.Equal(got, want) {
		t.Errorf("diff = %q, want %q", got, want)
	}
}

func TestDiffShowsDiskActionThatAnOlderAgentDoesNotKnow(t *testing.T) {
	st := ran("n1", "r/web:1", "", "")
	st.known = reconcile.AllContainerSpecFields()
	st.desired["web"].DiskLimitBytes, st.desired["web"].DiskLimitAction = 1<<20, "stop"
	if got := diffLines([]nodeState{st}); len(got) != 0 {
		t.Errorf("current agent: %q", got)
	}
	delete(st.known, 39)
	want := []string{"n1 web disk: Disk/DiskUseUnknown: disk_limit_action stop is not in force: the node's workload agent only reports it; update the agent"}
	if got := diffLines([]nodeState{st}); !slices.Equal(got, want) {
		t.Errorf("diff = %q, want %q", got, want)
	}
	if got := diffLines([]nodeState{older(st)}); len(got) != 1 || !strings.Contains(got[0], "disk_limit_bytes 1048576 is not checked") {
		t.Errorf("an agent that knows neither: %q", got)
	}
	if got := diskLines("web", []nodeState{st}); len(got) != 1 || !strings.Contains(got[0], "; limit 1048576 (stop)") {
		t.Errorf("disk_usage = %q", got)
	}
}

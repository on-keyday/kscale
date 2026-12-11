package container

import (
	"strings"
	"testing"
	"time"

	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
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
	if got != "limits desired=cpu=500m memory=67108864 actual=none" {
		t.Fatalf("old-agent note = %q", got)
	}
	refused := &pb.WorkloadServiceContainerStatus{State: "RUNNING", LimitsError: "update limits: not supported"}
	got = strings.Join(limitsNotes(desired, refused), " ")
	if !strings.HasSuffix(got, "(limits: update limits: not supported)") {
		t.Fatalf("refused note = %q", got)
	}
	// No limits declared, none in force: nothing to report.
	if got := limitsNotes(&pbaccess.ResourceContainerActionGetResponseDTO{}, old); len(got) != 0 {
		t.Fatalf("unlimited container reported: %v", got)
	}
}

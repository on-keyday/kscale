package main

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	pb "github.com/on-keyday/kscale/protobuf/proto"
	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
	wkt "github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/workload"
)

// The volume calls answer with what the engine knows, and delete in its volume root.
func TestVolumeCalls(t *testing.T) {
	ctx, root := context.Background(), t.TempDir()
	rt := &gateRuntime{pods: map[string]*criapi.PodSandbox{}, ctrs: map[string]*criapi.Container{}}
	dp := &gateDatapath{attached: true}
	engine := newEngine(rt, dp, nil, workload.WithVolumeRoot(root))
	defer engine.Close()
	logger := slog.New(slog.DiscardHandler)
	svc := &workloadService{engine: engine, sync: &endpointSync{engine: engine, dp: dp, logger: logger}, conn: 1, logger: logger}
	req := &pb.WorkloadServiceApplyContainersRequest{Containers: []*pb.WorkloadServiceContainerSpec{{Name: "web", Image: "web:1", Restart: "always", Volumes: []string{"data:/data"}}}}
	if _, err := svc.ApplyContainers(ctx, req); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "old"), 0o755); err != nil {
		t.Fatal(err)
	}
	resp, err := svc.ListVolumes(ctx, &wkt.Empty{})
	if err != nil || len(resp.Volumes) != 2 {
		t.Fatalf("ListVolumes = %+v, %v", resp, err)
	}
	if v := resp.Volumes[0]; v.Name != "data" || len(v.UsedBy) != 1 || v.UsedBy[0] != "web" || v.LastContainer != "web" || v.LastGivenUnixMs <= 0 || v.CreatedUnixMs <= 0 {
		t.Errorf("data = %+v", v)
	}
	// One the agent did not make: 0, not the zero time's milliseconds.
	if v := resp.Volumes[1]; v.Name != "old" || len(v.UsedBy) != 0 || v.LastGivenUnixMs != 0 || v.CreatedUnixMs != 0 {
		t.Errorf("old = %+v", v)
	}
	if _, err := svc.DeleteVolume(ctx, &pb.WorkloadServiceDeleteVolumeRequest{Name: "data"}); err == nil {
		t.Error("a volume in use was deleted")
	}
	del, err := svc.DeleteVolume(ctx, &pb.WorkloadServiceDeleteVolumeRequest{Name: "old"})
	if err != nil || del.Unfinished {
		t.Errorf("delete old: %+v, %v", del, err)
	}
	if os.Getuid() != 0 { // root removes this one too
		dir := filepath.Join(root, "stuck", "closed")
		if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o500); err != nil {
			t.Fatal(err)
		}
		del, err := svc.DeleteVolume(ctx, &pb.WorkloadServiceDeleteVolumeRequest{Name: "stuck"})
		if err != nil || !del.Unfinished || !strings.Contains(del.Left, filepath.Join(root, ".deleted-stuck.")) {
			t.Errorf("delete stuck: %+v, %v", del, err)
		}
		rest, _ := filepath.Glob(filepath.Join(root, ".deleted-stuck.*"))
		if len(rest) != 1 {
			t.Fatalf("left: %q", rest)
		}
		if err := os.Chmod(filepath.Join(rest[0], "closed"), 0o700); err != nil {
			t.Fatal(err)
		}
		if del, err := svc.DeleteVolume(ctx, &pb.WorkloadServiceDeleteVolumeRequest{Name: filepath.Base(rest[0])}); err != nil || del.Unfinished {
			t.Errorf("delete the rest: %+v, %v", del, err)
		}
	}
	if ents, _ := os.ReadDir(root); len(ents) != 1 || ents[0].Name() != "data" {
		t.Errorf("volume root has %v, want data only", ents)
	}
}

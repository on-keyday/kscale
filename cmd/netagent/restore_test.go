package main

import (
	"log/slog"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/dataplane"
	pb "github.com/on-keyday/kscale/protobuf/proto"
)

// The fronts come back without the control plane, and the QUIC-LB secret, which
// the control plane sends to every node, is not on this one's disk. No interface
// is bound, so nothing touches the kernel (netmgr's tests do).
func TestFrontsAreRestored(t *testing.T) {
	cfg := dataplane.Config{DataDir: t.TempDir(), App: "net", Restore: dataplane.RestoreConfig{After: time.Hour, MaxAge: time.Hour}}
	logger := slog.New(slog.DiscardHandler)
	cfg.Hooks = newNetHooks(&fakeManager{}, logger)
	a := dataplane.NewDetached(t.Context(), cfg, logger)
	if _, err := a.UpdateRemote(t.Context(), &pb.DataplaneServiceUpdateRemoteRequest{Remotes: []*pb.Destination{{ServerId: 1, IpAddr: "198.51.100.1", HardwareAddr: []byte{2, 0, 0, 0, 0, 1}}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.SyncSecret(t.Context(), &pb.DataplaneServiceSyncSecretRequest{SharedSecret: []byte("0123456789abcdef")}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(dataplane.CheckpointPath(cfg))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "secrets") {
		t.Errorf("a secret is recorded:\n%s", raw)
	}

	h := newNetHooks(&fakeManager{}, logger)
	restored := make(chan struct{})
	cfg.Hooks = h
	cfg.Restore = dataplane.RestoreConfig{After: time.Millisecond, MaxAge: time.Hour, Restored: func() { close(restored) }}
	dataplane.NewDetached(t.Context(), cfg, logger)
	select {
	case <-restored:
	case <-time.After(10 * time.Second):
		t.Fatal("not restored")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.remotes) != 1 || h.remotes[0].Address != netip.MustParseAddr("198.51.100.1") {
		t.Fatalf("fronts %+v", h.remotes)
	}
}

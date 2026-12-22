package controlplane

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"testing"

	"github.com/on-keyday/kscale/access"
	"github.com/on-keyday/kscale/access/audit"
	"github.com/on-keyday/kscale/access/predefined"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/service"
)

// recorder stands in for Handlers behind the gate: it only notes that it was reached.
type recorder struct {
	pb.UnimplementedControlPlaneServiceServer
	reached bool
}

func (r *recorder) Backup(context.Context, *pbaccess.ResourceControlPlaneActionBackupArgsDTO, *pb.ControlPlaneServiceBackupServerStream) error {
	r.reached = true
	return nil
}

// Only an admin under the CA manager authority may take a backup.
func TestBackupPolicy(t *testing.T) {
	const domain = "kscale.local"
	for _, c := range []struct {
		cn, role string
		allowed  bool
	}{
		{"admin.manager.ca.admin." + domain, "admin", true},
		{"viewer.manager.ca.admin." + domain, "viewer", false},
		{"monitor.manager.ca.admin." + domain, "monitor", false},
		{"node1.workload.dp.system." + domain, "workload", false},
		{"node1.workload.dp.system." + domain, "admin", false},
	} {
		root := access.NewRootAuthority(domain)
		// The authority the policy refers to exists in every control plane.
		if _, err := root.CreateLeafDescendant(access.NewFullName([]string{"admin", "ca", "manager", "seed"}), true); err != nil {
			t.Fatal(err)
		}
		fn, err := access.ParseCommonNameToFullNameStrict(c.cn, domain)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := root.CreateLeafDescendant(fn, true)
		if err != nil {
			t.Fatal(err)
		}
		user := access.NewUserContext(leaf, []access.Attribute{
			access.NewAttribute("application", c.role),
			access.NewAttribute("roles", []string{c.role}),
		})
		inner := &recorder{}
		g := &service.ControlPlaneGated{
			Inner:      inner,
			Controller: access.NewAccessController(predefined.PolicyMap),
			Resource:   predefined.ResourceMap()[predefined.ResourceControlPlane],
			Root:       root,
			Audit:      audit.NewLoggerAudit(io.Discard),
		}
		ctx := peer.WithPeer(context.Background(), peer.NewPeer(nil, access.NewContextCollector().CollectUser(user)))
		err = g.Backup(ctx, &pbaccess.ResourceControlPlaneActionBackupArgsDTO{}, nil)
		if (err == nil) != c.allowed || inner.reached != c.allowed {
			t.Errorf("%s as %s: err = %v, reached = %v, want allowed = %v", c.cn, c.role, err, inner.reached, c.allowed)
		}
	}
}

func TestBackupStreamsInOrder(t *testing.T) {
	want := bytes.Repeat([]byte("0123456789abcdef"), backupChunk/10)
	h := &Handlers{WriteBackup: func(w io.Writer) (int, error) {
		for b := want; len(b) > 0; {
			n := min(len(b), 1000)
			if _, err := w.Write(b[:n]); err != nil {
				return 0, err
			}
			b = b[n:]
		}
		return 2, nil
	}}
	var got []byte
	var last *pb.BackupChunk
	if err := h.backup(t.Context(), func(c *pb.BackupChunk) error { got = append(got, c.Data...); last = c; return nil }); err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(want); last.Sha256 != hex.EncodeToString(sum[:]) || last.LostVersions != 2 {
		t.Errorf("the last chunk is %+v", last)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("got %d bytes, want %d", len(got), len(want))
	}
}

func TestBackupRefusals(t *testing.T) {
	none := func(*pb.BackupChunk) error { return nil }
	if err := (&Handlers{}).backup(t.Context(), none); err == nil {
		t.Error("a backup without recipients was not refused")
	}
	boom := errors.New("boom")
	var h *Handlers
	var second error
	h = &Handlers{WriteBackup: func(io.Writer) (int, error) {
		second = h.backup(t.Context(), none)
		return 0, boom
	}}
	if err := h.backup(t.Context(), none); !errors.Is(err, boom) {
		t.Errorf("err = %v, want the writer's", err)
	}
	if second == nil || errors.Is(second, boom) {
		t.Errorf("a second backup at the same time: %v", second)
	}
	h.WriteBackup = func(io.Writer) (int, error) { return 0, nil }
	if err := h.backup(t.Context(), none); err != nil {
		t.Errorf("after a failed one: %v", err)
	}
}

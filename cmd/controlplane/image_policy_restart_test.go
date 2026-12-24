package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/on-keyday/kscale/cpbackup"
	"github.com/on-keyday/kscale/desiredstate"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

// bootedCP is one control plane boot over one data directory: the stores main.go
// registers, the keys loadDesiredKeys resolves for that directory, and the Manager that
// reads and writes desired.dat. Nothing is carried between boots but the file.
type bootedCP struct {
	dir     string
	stores  *desiredStores
	desired *desiredstate.Manager
}

func bootCP(t *testing.T, dir string) *bootedCP {
	t.Helper()
	// The data directory holds its own key after the first boot; the environment says
	// nothing, as it does for a control plane started the ordinary way.
	t.Setenv(caSecretEnv, "")
	t.Setenv(desiredSecretEnv, "")
	keys, err := loadDesiredKeys(dir, nil) // the desired state has a key of its own
	if err != nil {
		t.Fatal(err)
	}
	s := newDesiredStores()
	m := desiredstate.NewManager(filepath.Join(dir, cpbackup.DesiredPath), keys, slog.New(slog.DiscardHandler))
	s.register(m)
	if err := m.Load(); err != nil {
		t.Fatal(err)
	}
	return &bootedCP{dir: dir, stores: s, desired: m}
}

// save persists what the stores hold as the control plane does: Run is going, and the
// Flush that follows a change returns once that change is on disk.
func (c *bootedCP) save(t *testing.T) {
	t.Helper()
	runCtx, stop := context.WithCancel(t.Context())
	defer stop()
	done := make(chan struct{})
	go func() {
		c.desired.Run(runCtx, 10*time.Millisecond)
		close(done)
	}()
	if err := c.desired.Flush(t.Context()); err != nil {
		t.Fatalf("flush: %v", err)
	}
	stop()
	<-done
	if _, err := os.Stat(filepath.Join(c.dir, cpbackup.DesiredPath)); err != nil {
		t.Fatalf("nothing was saved: %v", err)
	}
}

func imagePolicies(t *testing.T, s *desiredStores) []string {
	t.Helper()
	got, err := s.imagePolicy.List(t.Context(), &pbaccess.ResourceImagePolicyActionListArgsDTO{})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, it := range got.Items {
		names = append(names, it.Name)
	}
	return names
}

// An image_policy is in force after a control plane restart, and so is its removal: what
// limits containers is what the next boot reads back from desired.dat, not what the boot
// that made the change still has in memory.
func TestImagePolicyIsInForceAcrossARestart(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()

	before := bootCP(t, dir)
	for _, p := range []*pbaccess.ResourceImagePolicyActionApplyArgsDTO{
		{Name: "team", Allow: []string{"registry.example/team/*"}},
		{Name: "base", Allow: []string{"docker.io/library/base"}},
	} {
		if _, err := before.stores.imagePolicy.Apply(ctx, p); err != nil {
			t.Fatalf("apply %s: %v", p.Name, err)
		}
	}
	before.save(t)

	// A control plane starting again on the same data directory: the policies, each rule
	// of them, are in what it reads back.
	after := bootCP(t, dir)
	if got := imagePolicies(t, after.stores); len(got) != 2 || got[0] != "base" || got[1] != "team" {
		t.Fatalf("the restarted control plane reads %v, want [base team]", got)
	}
	for _, allowed := range []string{
		"registry.example/team/web:1",   // a repository under the allowed prefix
		"registry.example/team/web",     // the same without a tag
		"registry.example/team/app/web", // a repository deeper under it
		"docker.io/library/base:latest", // the named repository, tag filled in by the runtime
	} {
		if err := after.stores.imagePolicy.Check(allowed); err != nil {
			t.Errorf("%s: refused after the restart: %v", allowed, err)
		}
	}
	for _, refused := range []string{
		"registry.example/other/web:1", // another repository of the same registry
		"someone/app",                  // docker.io/library/someone/app: it was never allowed
		"docker.io/library/other",      // a repository beside the named one
	} {
		if err := after.stores.imagePolicy.Check(refused); err == nil {
			t.Errorf("%s: allowed after the restart, want refused", refused)
		}
	}
	// The entry is there as an entry: it has a revision, and a write that expected an
	// empty store is refused by it.
	if _, err := after.stores.imagePolicy.Apply(ctx, &pbaccess.ResourceImagePolicyActionApplyArgsDTO{
		Name: "team", Allow: []string{"other.example/*"}, ExpectAbsent: true,
	}); !errors.Is(err, desiredstate.ErrConflict) {
		t.Errorf("expect_absent on a restored policy: %v, want a conflict", err)
	}

	// And so is its removal: the next boot does not limit what this one took the limit off.
	for _, name := range []string{"team", "base"} {
		if _, err := after.stores.imagePolicy.Delete(ctx, &pbaccess.ResourceImagePolicyActionDeleteArgsDTO{Name: name}); err != nil {
			t.Fatalf("delete %s: %v", name, err)
		}
	}
	after.save(t)
	third := bootCP(t, dir)
	if got := imagePolicies(t, third.stores); len(got) != 0 {
		t.Fatalf("the deleted policies are back: %v", got)
	}
	if err := third.stores.imagePolicy.Check("registry.example/other/web:1"); err != nil {
		t.Errorf("with no image_policy left: %v", err)
	}
}

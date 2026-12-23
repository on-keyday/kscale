package workload

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
)

// anyFilesystem lets a test keep its secret root in a temp dir, tmpfs or not.
func anyFilesystem(t *testing.T) {
	t.Helper()
	was := memoryBacked
	memoryBacked = func(string) error { return nil }
	t.Cleanup(func() { memoryBacked = was })
}

func secretFileEngine(t *testing.T, f *fakeRuntime, opts ...Option) (*Engine, string) {
	t.Helper()
	anyFilesystem(t)
	root := filepath.Join(t.TempDir(), "secrets")
	e := NewEngine(f, nil, append([]Option{WithVolumeRoot(t.TempDir()), WithSecretRoot(root)}, opts...)...)
	t.Cleanup(e.Close)
	return e, root
}

func withSecretFile(value, tag string) Spec {
	s := nginx()
	s.SecretFiles = []string{"/etc/app/tls.key=api"}
	s.Secrets = map[string]Secret{"api": {Value: value, Tag: tag}}
	return s
}

// secretMount is the one mount of container web, and the content behind it.
func secretMount(t *testing.T, f *fakeRuntime) (*criapi.Mount, string) {
	t.Helper()
	m := f.mounts[f.byName("web").Id]
	if len(m) != 1 {
		t.Fatalf("mounts = %+v, want one", m)
	}
	b, err := os.ReadFile(m[0].HostPath)
	if err != nil {
		t.Fatal(err)
	}
	return m[0], string(b)
}

func secretDirs(t *testing.T, root string) []string {
	t.Helper()
	entries, err := os.ReadDir(root)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	var out []string
	for _, ent := range entries {
		out = append(out, ent.Name())
	}
	return out
}

func TestSecretFileMounted(t *testing.T) {
	f := newFake()
	e, root := secretFileEngine(t, f)
	const value = "-----BEGIN KEY-----\nabc\n"
	if err := applySettled(context.Background(), e, []Spec{withSecretFile(value, "t1")}); err != nil {
		t.Fatal(err)
	}
	c := f.byName("web")
	m, got := secretMount(t, f)
	if m.ContainerPath != "/etc/app/tls.key" || !m.Readonly || filepath.Dir(filepath.Dir(m.HostPath)) != root || got != value {
		t.Fatalf("mount = %+v, content %q", m, got)
	}
	for path, want := range map[string]os.FileMode{m.HostPath: 0o444, filepath.Dir(m.HostPath): 0o700, root: 0o700} {
		if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != want {
			t.Fatalf("%s: %v, %v, want mode %o", path, fi.Mode(), err, want)
		}
	}
	for _, kv := range f.envs[c.Id] {
		if strings.Contains(kv.Value, "BEGIN KEY") {
			t.Fatalf("env %s holds the value", kv.Key)
		}
	}
	for k, v := range c.Labels {
		if strings.Contains(v, "BEGIN KEY") {
			t.Fatalf("label %s holds the value", k)
		}
	}
	// Removed with the container.
	if err := e.Apply(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if left := secretDirs(t, root); len(left) != 0 {
		t.Fatalf("left after the container was removed: %v", left)
	}
}

func TestSecretFileRotationRecreates(t *testing.T) {
	f := newFake()
	e, root := secretFileEngine(t, f)
	ctx := context.Background()
	if err := applySettled(ctx, e, []Spec{withSecretFile("old", "t1")}); err != nil {
		t.Fatal(err)
	}
	first := f.byName("web").Id
	if err := applySettled(ctx, e, []Spec{withSecretFile("old", "t1")}); err != nil {
		t.Fatal(err)
	}
	if f.byName("web").Id != first {
		t.Fatal("the same value recreated the container")
	}
	if err := e.Apply(ctx, []Spec{withSecretFile("new", "t2")}); err != nil { // one converge: no sweep after it
		t.Fatal(err)
	}
	if _, got := secretMount(t, f); f.byName("web").Id == first || got != "new" {
		t.Fatalf("after a rotation: container %s (was %s), content %q", f.byName("web").Id, first, got)
	}
	if dirs := secretDirs(t, root); len(dirs) != 1 {
		t.Fatalf("directories = %v, want the new container's only", dirs)
	}
}

// What stops the files from being written leaves the running container, and its
// files, alone.
func TestSecretFileFailureKeepsRunningContainer(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name, want string
		breakIt    func(t *testing.T, e *Engine, s *Spec)
	}{
		{"secret gone", `"api" does not exist`, func(_ *testing.T, _ *Engine, s *Spec) { s.Secrets = nil }},
		{"no root", "no directory", func(_ *testing.T, e *Engine, _ *Spec) { e.secretRoot = "" }},
		{"on a disk", "on a disk", func(_ *testing.T, _ *Engine, _ *Spec) {
			memoryBacked = func(string) error { return errors.New("on a disk") }
		}},
		{"root open to others", "want 0700", func(t *testing.T, e *Engine, _ *Spec) {
			if err := os.Chmod(e.secretRoot, 0o755); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFake()
			e, _ := secretFileEngine(t, f)
			if err := applySettled(ctx, e, []Spec{withSecretFile("v", "t1")}); err != nil {
				t.Fatal(err)
			}
			running := f.byName("web").Id
			s := withSecretFile("v2", "t2")
			c.breakIt(t, e, &s)
			if err := applySettled(ctx, e, []Spec{s}); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
			if got := f.byName("web"); got == nil || got.Id != running || got.State != criapi.ContainerState_CONTAINER_RUNNING {
				t.Fatalf("running container was touched: %+v", got)
			}
			if _, got := secretMount(t, f); got != "v" {
				t.Fatalf("its file now holds %q", got)
			}
		})
	}
}

// A create that fails leaves no file behind.
func TestSecretFileFailedCreate(t *testing.T) {
	f := newFake()
	e, root := secretFileEngine(t, f)
	f.images["nginx:1"] = true
	f.runErr = errors.New("no sandbox")
	if err := e.Apply(context.Background(), []Spec{withSecretFile("v", "t1")}); err == nil {
		t.Fatal("no error")
	}
	if left := secretDirs(t, root); len(left) != 0 {
		t.Fatalf("left after a failed create: %v", left)
	}
}

// An agent that died left files of a container that is gone: the next one removes
// them at its first converge, and keeps a running container's and what is not a
// container's directory.
func TestSecretFileSweepAfterAgentDied(t *testing.T) {
	f := newFake()
	e, root := secretFileEngine(t, f)
	ctx := context.Background()
	spec := withSecretFile("v", "t1")
	if err := applySettled(ctx, e, []Spec{spec}); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(root, "gone."+strings.Repeat("a", 32))
	other := filepath.Join(root, "not-ours")
	for _, d := range []string{stale, other} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	id := f.byName("web").Id
	e2 := NewEngine(f, nil, WithSecretRoot(root))
	defer e2.Close()
	if err := e2.Converge(ctx); err != nil { // no set yet: nothing is known to be stale
		t.Fatal(err)
	}
	if _, err := os.Stat(stale); err != nil {
		t.Fatalf("swept before a desired set arrived: %v", err)
	}
	if err := e2.Apply(ctx, []Spec{spec}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stale); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale directory still there (%v)", err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatalf("a directory that is not a container's was removed: %v", err)
	}
	if _, got := secretMount(t, f); f.byName("web").Id != id || got != "v" {
		t.Fatal("the running container or its file was touched")
	}
	// It exits for good: its files are of no use any more.
	never := spec
	never.Restart = "never"
	if err := e2.Apply(ctx, []Spec{never}); err != nil {
		t.Fatal(err)
	}
	f.byName("web").State = criapi.ContainerState_CONTAINER_EXITED
	if err := e2.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if dirs := secretDirs(t, root); len(dirs) != 1 || dirs[0] != "not-ours" {
		t.Fatalf("after the exit: %v", dirs)
	}
}

// A reboot without the control plane: the tmpfs is empty and the container has
// exited. The restore record has the value, so the container comes back with its
// file.
func TestSecretFileRestoredAfterReboot(t *testing.T) {
	f := newFake()
	path := filepath.Join(t.TempDir(), "record.json")
	e, root := secretFileEngine(t, f, WithRecord(path))
	ctx := context.Background()
	if err := applySettled(ctx, e, []Spec{withSecretFile("v", "t1")}); err != nil {
		t.Fatal(err)
	}
	before := f.byName("web").Id
	e.Close()
	if err := os.RemoveAll(root); err != nil {
		t.Fatal(err)
	}
	f.byName("web").State = criapi.ContainerState_CONTAINER_EXITED

	e2 := NewEngine(f, nil, WithSecretRoot(root), WithRecord(path))
	defer e2.Close()
	if restored, err := e2.Restore(ctx, time.Hour); !restored || err != nil {
		t.Fatalf("Restore = %v, %v", restored, err)
	}
	if _, got := secretMount(t, f); f.byName("web").Id == before || got != "v" {
		t.Fatalf("container %s (was %s), content %q", f.byName("web").Id, before, got)
	}
}

func TestSpecHashSecretFiles(t *testing.T) {
	a := specHash(withSecretFile("a", "t1"))
	if a != specHash(withSecretFile("b", "t1")) || a == specHash(withSecretFile("a", "t2")) || a == specHash(nginx()) {
		t.Fatal("the hash must follow the reference and the tag, not the value")
	}
}

func TestValidateSecretFiles(t *testing.T) {
	for _, bad := range [][]string{
		{"/k"}, {"=api"}, {"k=api"}, {"/=api"}, {"/k="}, {"/a/../k=api"}, {"/k/=api"}, {"/k=a/b"}, {"/k\x00=api"},
		{"/proc/k=api"}, {"/sys=api"}, {"/dev/k=api"}, {"/" + strings.Repeat("a", 256) + "=api"},
		{"/k=a", "/k=b"}, {"/k=a", "/k/l=b"}, {"/k/l=a", "/k=b"},
		{"/data/k=api"}, {"/data=api"}, {"/x=api"},
	} {
		s := nginx()
		s.Volumes = []string{"v:/data", "w:/x/y"}
		s.SecretFiles = bad
		if s.Validate() == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	s := nginx()
	s.Volumes = []string{"v:/data"}
	s.SecretFiles = []string{"/data2=api", "/etc/a=b.key=api", "/etc/a=other", "/developer/k=api"}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	got, err := ParseSecretFiles(s.SecretFiles[1:2])
	if err != nil || got[0] != (SecretFile{Path: "/etc/a=b.key", Name: "api"}) {
		t.Fatalf("%+v, %v", got, err)
	}
}

func TestMemoryBacked(t *testing.T) {
	if err := memoryBacked("/proc"); err == nil {
		t.Fatal("/proc taken for a tmpfs")
	}
	if fi, err := os.Stat("/dev/shm"); err == nil && fi.IsDir() {
		if err := memoryBacked("/dev/shm"); err != nil {
			t.Fatal(err)
		}
	}
}

// A rolled back container's file secrets follow the control plane's like its
// environment's: rotated or gone if the current declaration references them too,
// else as last sent.
func TestSecretsForCoversFiles(t *testing.T) {
	good := withSecretFile("old", "t1")
	if got := secretsFor(good, withSecretFile("new", "t2")); got["api"].Value != "new" {
		t.Fatalf("rotated: %v", got)
	}
	gone := withSecretFile("", "")
	gone.Secrets = nil
	if got := secretsFor(good, gone); len(got) != 0 {
		t.Fatalf("deleted: %v", got)
	}
	if got := secretsFor(good, nginx()); got["api"].Value != "old" {
		t.Fatalf("not referenced any more: %v", got)
	}
}

// An update whose file secret is missing has not begun, so the last healthy
// declaration runs meanwhile; once the secret is there, the update does.
func TestUpdateWithoutItsSecretFileHasNotBegun(t *testing.T) {
	anyFilesystem(t)
	rt := newRolloutTest(t, WithSecretRoot(filepath.Join(t.TempDir(), "secrets")))
	rt.apply(version("web:1", 1))
	rt.after(healthyAfter)
	rt.f.images["web:2"] = true
	rt.f.crash("web", 1, "Error", rt.clock, rt.clock)
	s := version("web:2", 2)
	s.SecretFiles = []string{"/run/k=a"}
	for range 10 {
		rt.advance(time.Minute)
		if err := rt.e.Apply(context.Background(), []Spec{s}); err == nil {
			t.Fatal("no error for the missing secret")
		}
	}
	rt.wantRuns("web:1")
	rt.wantUpdate(UpdatePending, "secret")
	s.Secrets = map[string]Secret{"a": {Value: "v", Tag: "1"}}
	rt.apply(s)
	rt.wantRuns("web:2")
}

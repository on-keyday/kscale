package workload

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
)

func runningAs(user string, vols ...string) Spec {
	s := nginx()
	s.RunAs, s.Volumes = user, vols
	return s
}

func securityOf(t *testing.T, s Spec) *criapi.LinuxContainerSecurityContext {
	t.Helper()
	f := newFake()
	f.handlers = []*criapi.RuntimeHandler{handler("", true)}
	e := NewEngine(f, nil, WithVolumeRoot(t.TempDir()))
	defer e.Close()
	if err := applySettled(context.Background(), e, []Spec{s}); err != nil {
		t.Fatal(err)
	}
	return f.linux[f.byName("web").Id].SecurityContext
}

func TestRunAsPassedToCRI(t *testing.T) {
	for _, c := range []struct {
		runAs, nnp string
		uid, gid   int64
		wantNNP    bool
	}{
		{"1000", "", 1000, 1000, true},
		{"1000:0", "", 1000, 0, true},
		{"1000:2000", NoNewPrivsOff, 1000, 2000, false},
		{"0", "", 0, 0, false},
		{"0:1000", "", 0, 1000, false},
		{"0", NoNewPrivsOn, 0, 0, true},
	} {
		s := runningAs(c.runAs)
		s.NoNewPrivs = c.nnp
		sc := securityOf(t, s)
		if sc.RunAsUser == nil || sc.RunAsUser.Value != c.uid || sc.RunAsGroup == nil || sc.RunAsGroup.Value != c.gid || sc.NoNewPrivs != c.wantNNP || sc.ReadonlyRootfs {
			t.Errorf("%+v: security context %+v", c, sc)
		}
	}
	s := runningAs("1000")
	s.UserNamespace = UserNamespacePod
	if sc := securityOf(t, s); sc.RunAsUser.Value != 1000 || !sc.NoNewPrivs {
		t.Errorf("in a user namespace: %+v, want the container's own ids", sc)
	}
}

// Without the declaration the request and the hash are what they were.
func TestNoUserUnlessDeclared(t *testing.T) {
	for _, nnp := range []string{"", NoNewPrivsOff} {
		s := nginx()
		s.NoNewPrivs = nnp
		if sc := securityOf(t, s); sc.RunAsUser != nil || sc.RunAsGroup != nil || sc.NoNewPrivs || sc.ReadonlyRootfs {
			t.Errorf("%q: %+v", nnp, sc)
		}
		if got := specHash(s); got != "c4458603a076274d3595873055114d66" { // TestSeccompHash's
			t.Errorf("%q: hash %s: running containers would be recreated", nnp, got)
		}
	}
	s := nginx()
	s.NoNewPrivs, s.ReadonlyRootfs = NoNewPrivsOn, true
	if sc := securityOf(t, s); sc.RunAsUser != nil || !sc.NoNewPrivs || !sc.ReadonlyRootfs {
		t.Errorf("without run_as: %+v", sc)
	}
}

func TestRunAsHash(t *testing.T) {
	seen := map[string]Spec{}
	for _, s := range []Spec{
		{}, {RunAs: "0"}, {RunAs: "1000"}, {RunAs: "1000:0"}, {RunAs: "1000", NoNewPrivs: NoNewPrivsOff},
		{NoNewPrivs: NoNewPrivsOn}, {RunAs: "0", NoNewPrivs: NoNewPrivsOn}, {ReadonlyRootfs: true},
	} {
		h := specHash(s)
		if other, ok := seen[h]; ok {
			t.Errorf("%+v and %+v hash alike", s, other)
		}
		seen[h] = s
	}
	if specHash(Spec{RunAs: "1000"}) != specHash(Spec{RunAs: "1000:1000", NoNewPrivs: NoNewPrivsOn}) {
		t.Error("two spellings of the same container hash apart")
	}
}

func TestRunAsValidate(t *testing.T) {
	for _, bad := range []string{"-1", "1000:-1", "2147483648", "0:2147483648", "4294967296", "app", "1000:app", ":", "1000:", ":1000", "01000", "+1", " 1", "1:2:3", "0x10",
		"1879048192", "0:2147352575"} { // the last two: ids of user namespaces
		if err := runningAs(bad).Validate(); err == nil {
			t.Errorf("run_as %q accepted", bad)
		}
	}
	for _, ok := range []string{"", "0", "0:0", "1000", "65534:65534", "1000700000", "2147483647"} {
		if err := runningAs(ok).Validate(); err != nil {
			t.Errorf("run_as %q: %v", ok, err)
		}
	}
	pod := runningAs("65535")
	pod.UserNamespace = UserNamespacePod
	if err := pod.Validate(); err != nil {
		t.Error(err)
	}
	for _, id := range []string{"65536", "0:65536"} {
		pod.RunAs = id
		if err := pod.Validate(); err == nil {
			t.Errorf("run_as %q accepted in a user namespace of 65536 ids", id)
		}
	}
	s := nginx()
	for _, bad := range []string{"yes", "True", "1"} {
		s.NoNewPrivs = bad
		if s.Validate() == nil {
			t.Errorf("no_new_privs %q accepted", bad)
		}
	}
	for _, c := range []struct {
		runAs, nnp string
		ok         bool
	}{{"1000", "", false}, {"1000", NoNewPrivsOn, false}, {"1000", NoNewPrivsOff, true}, {"0", NoNewPrivsOn, true}, {"", NoNewPrivsOn, true}} {
		s := runningAs(c.runAs)
		s.NoNewPrivs, s.Capabilities = c.nnp, []string{"IPC_LOCK"}
		if err := s.Validate(); (err == nil) != c.ok {
			t.Errorf("a capability with %+v: %v", c, err)
		}
	}
}

func applyOnVolumes(t *testing.T, root string, s Spec) (string, error) {
	t.Helper()
	var log bytes.Buffer
	e := NewEngine(newFake(), slog.New(slog.NewTextHandler(&log, nil)), WithVolumeRoot(root))
	defer e.Close()
	err := applySettled(context.Background(), e, []Spec{s})
	return log.String(), err
}

func wantMode(t *testing.T, dir string, want os.FileMode) {
	t.Helper()
	if fi, err := os.Stat(dir); err != nil || fi.Mode() != want|os.ModeDir {
		t.Errorf("%s: %v, %v, want mode %v", filepath.Base(dir), fi.Mode(), err, want)
	}
}

const cannotWrite = "cannot write to the top of its volume"

// otherUser is a uid that is not the test's.
const otherUser = "1000700000"

func TestVolumeOpenedToTheDeclaredUser(t *testing.T) {
	root := t.TempDir()
	// Made before by a container without a user, and still empty.
	if err := os.Mkdir(filepath.Join(root, "old"), 0o755); err != nil {
		t.Fatal(err)
	}
	log, err := applyOnVolumes(t, root, runningAs(otherUser, "new:/new", "old:/old", "read:/read:ro"))
	if err != nil || strings.Contains(log, cannotWrite) {
		t.Fatalf("%v, log %s", err, log)
	}
	wantMode(t, filepath.Join(root, "new"), 0o777)
	wantMode(t, filepath.Join(root, "old"), 0o777)
	wantMode(t, filepath.Join(root, "read"), 0o755)
}

func TestVolumeNotOpenedForRootOrTheImagesUser(t *testing.T) {
	for _, user := range []string{"", "0", "0:1000"} {
		root := t.TempDir()
		if _, err := applyOnVolumes(t, root, runningAs(user, "data:/data")); err != nil {
			t.Fatal(err)
		}
		wantMode(t, filepath.Join(root, "data"), 0o755)
	}
}

// What is in a volume was put there under its permissions: they stay, and the
// container is created with a word about it in the log.
func TestVolumeWithContentKeepsItsMode(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "data")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "model"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	log, err := applyOnVolumes(t, root, runningAs(otherUser, "data:/data"))
	if err != nil || !strings.Contains(log, cannotWrite) {
		t.Fatalf("%v, log %q", err, log)
	}
	wantMode(t, dir, 0o755)
	// Given to every user by the operator: nothing to say.
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if log, err := applyOnVolumes(t, root, runningAs(otherUser, "data:/data")); err != nil || strings.Contains(log, cannotWrite) {
		t.Fatalf("%v, log %q", err, log)
	}
}

func TestVolumeSymlinkRefusedForADeclaredUser(t *testing.T) {
	root, target := t.TempDir(), t.TempDir()
	if err := os.Chmod(target, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(root, "evil")); err != nil {
		t.Fatal(err)
	}
	if _, err := applyOnVolumes(t, root, runningAs(otherUser, "evil:/data")); err == nil || !strings.Contains(err.Error(), "not a plain directory") {
		t.Fatalf("err = %v", err)
	}
	wantMode(t, target, 0o755)
}

// An empty directory that is not as the agent makes it was prepared by somebody.
func TestPreparedVolumeKeepsItsMode(t *testing.T) {
	for _, mode := range []os.FileMode{0o700, 0o770 | os.ModeSetgid, 0o755 | os.ModeSticky} {
		root := t.TempDir()
		dir := filepath.Join(root, "data")
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
		if log, err := applyOnVolumes(t, root, runningAs(otherUser, "data:/data")); err != nil || !strings.Contains(log, cannotWrite) {
			t.Fatalf("%v: %v, log %q", mode, err, log)
		}
		wantMode(t, dir, mode)
	}
	// Another owner's, seen from the agent.
	defer func() { agentUID = os.Geteuid }()
	agentUID = func() int { return os.Geteuid() + 1 }
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "data"), 0o755); err != nil {
		t.Fatal(err)
	}
	if log, err := applyOnVolumes(t, root, runningAs(otherUser, "data:/data")); err != nil || !strings.Contains(log, cannotWrite) {
		t.Fatalf("%v, log %q", err, log)
	}
	wantMode(t, filepath.Join(root, "data"), 0o755)
}

// The container that stays while its replacement is refused gets the new limits.
func TestRefusedVolumeStillAppliesLimits(t *testing.T) {
	was := usernsOpenPath
	usernsOpenPath = func(string) (bool, error) { return true, nil }
	defer func() { usernsOpenPath = was }()
	f := newFake()
	e := NewEngine(f, nil, WithVolumeRoot(t.TempDir()))
	defer e.Close()
	if err := applySettled(context.Background(), e, []Spec{nginx()}); err != nil {
		t.Fatal(err)
	}
	id := f.byName("web").Id
	s := runningAs(otherUser, "data:/data")
	s.MemoryLimitBytes = 64 << 20
	if err := applySettled(context.Background(), e, []Spec{s}); err == nil {
		t.Fatal("not refused")
	}
	if c := f.byName("web"); c == nil || c.Id != id || f.res[id] == nil || f.res[id].MemoryLimitInBytes != 64<<20 {
		t.Fatalf("container %+v, resources %+v", c, f.res[id])
	}
}

// A directory open to every uid must not be within reach of the node's users.
func TestVolumeNotOpenedInAnOpenRoot(t *testing.T) {
	was := usernsOpenPath
	usernsOpenPath = func(string) (bool, error) { return true, nil }
	defer func() { usernsOpenPath = was }()
	root := t.TempDir()
	if _, err := applyOnVolumes(t, root, runningAs(otherUser, "data:/data")); err == nil || !strings.Contains(err.Error(), "chmod o-rwx") {
		t.Fatalf("err = %v", err)
	}
	wantMode(t, filepath.Join(root, "data"), 0o755)
	// One the user can write to already needs no opening.
	if err := os.Chmod(filepath.Join(root, "data"), 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := applyOnVolumes(t, root, runningAs(otherUser, "data:/data")); err != nil {
		t.Fatal(err)
	}
}

// A program that needs root: with a deadline the node goes back to the user that
// was healthy.
func TestRollbackOfDeclaringRunAs(t *testing.T) {
	rt := newRolloutTest(t)
	rt.apply(version("web:1", 1))
	rt.after(healthyAfter)
	s := version("web:1", 2)
	s.RunAs = "1000"
	rt.apply(s)
	user := func() *criapi.Int64Value { return rt.f.linux[rt.f.byName("web").Id].SecurityContext.RunAsUser }
	if user() == nil {
		t.Fatal("the update does not run as its user")
	}
	for range 60 {
		if c := rt.f.byName("web"); user() != nil && c.State == criapi.ContainerState_CONTAINER_RUNNING {
			rt.f.crash("web", 1, "Error", rt.clock, rt.clock)
		}
		rt.after(time.Second)
	}
	rt.wantUpdate(UpdateRolledBack, "")
	if u := user(); u != nil {
		t.Fatalf("went back, but runs as %d", u.Value)
	}
}

package workload

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
)

func handler(name string, userns bool) *criapi.RuntimeHandler {
	return &criapi.RuntimeHandler{Name: name, Features: &criapi.RuntimeHandlerFeatures{UserNamespaces: userns}}
}

func inUserns(name string) Spec {
	s := nginx()
	s.Name, s.UserNamespace = name, UserNamespacePod
	return s
}

// usernsOf is the user namespace the named container was created in: the same in
// the sandbox's request, the container's and each of its mounts, or it fails.
func usernsOf(t *testing.T, f *fakeRuntime, name string) *criapi.UserNamespace {
	t.Helper()
	c := f.byName(name)
	if c == nil {
		t.Fatalf("no container %s", name)
	}
	pod := f.sandboxes[c.PodSandboxId].Config.Linux.SecurityContext.NamespaceOptions.UsernsOptions
	var ctr *criapi.UserNamespace
	if o := f.linux[c.Id].SecurityContext.NamespaceOptions; o != nil {
		ctr = o.UsernsOptions
	}
	if !reflect.DeepEqual(pod, ctr) {
		t.Fatalf("%s: sandbox %+v, container %+v: the runtime refuses that", name, pod, ctr)
	}
	for _, m := range f.mounts[c.Id] {
		var uids, gids []*criapi.IDMapping
		if pod != nil {
			uids, gids = pod.Uids, pod.Gids
		}
		if !reflect.DeepEqual(m.UidMappings, uids) || !reflect.DeepEqual(m.GidMappings, gids) {
			t.Fatalf("%s: mount %+v is not mapped as the container is (%+v)", name, m, pod)
		}
	}
	return pod
}

func wantBase(t *testing.T, f *fakeRuntime, name string, base uint32) {
	t.Helper()
	ns := usernsOf(t, f, name)
	want := []*criapi.IDMapping{{HostId: base, Length: 65536}}
	if ns == nil || ns.Mode != criapi.NamespaceMode_POD || !reflect.DeepEqual(ns.Uids, want) || !reflect.DeepEqual(ns.Gids, want) {
		t.Fatalf("%s: user namespace %+v, want uids and gids 0-65535 at %d", name, ns, base)
	}
}

// The volume and the secret file are mapped too: without that root in the
// container could not write the one, and the runtime might not reach the other.
func TestUsernsPassedToCRI(t *testing.T) {
	f := newFake()
	f.handlers = []*criapi.RuntimeHandler{handler("", true)}
	e, _ := secretFileEngine(t, f)
	s := withSecretFile("v", "t1")
	s.UserNamespace, s.Volumes = UserNamespacePod, []string{"data:/data"}
	if err := applySettled(context.Background(), e, []Spec{s}); err != nil {
		t.Fatal(err)
	}
	if n := len(f.mounts[f.byName("web").Id]); n != 2 {
		t.Fatalf("%d mounts, want the volume and the secret file", n)
	}
	wantBase(t, f, "web", usernsFirst)
	if p := f.linux[f.byName("web").Id].SecurityContext.Seccomp; p == nil || p.ProfileType != criapi.SecurityProfile_RuntimeDefault {
		t.Fatalf("seccomp profile = %+v", p)
	}
}

// Without the declaration nothing in the requests changes, whatever the runtime
// can do, and neither does the hash.
func TestNoUsernsUnlessDeclared(t *testing.T) {
	for _, mode := range []string{"", UserNamespaceHost} {
		f := newFake()
		f.handlers = []*criapi.RuntimeHandler{handler("", false), handler("runc", true)}
		e := NewEngine(f, nil, WithVolumeRoot(t.TempDir()))
		defer e.Close()
		s := nginx()
		s.UserNamespace, s.Volumes = mode, []string{"data:/data"}
		if err := applySettled(context.Background(), e, []Spec{s}); err != nil {
			t.Fatal(err)
		}
		if ns := usernsOf(t, f, "web"); ns != nil {
			t.Fatalf("%q: user namespace %+v", mode, ns)
		}
		c := f.byName("web")
		r := f.sandboxes[c.PodSandboxId]
		if _, ok := r.Config.Labels[labelUserns]; ok || r.RuntimeHandler != "" || f.linux[c.Id].SecurityContext.NamespaceOptions != nil {
			t.Fatalf("%q: request %+v", mode, r)
		}
		s.Volumes = nil
		if got := specHash(s); got != "c4458603a076274d3595873055114d66" { // TestSeccompHash's
			t.Fatalf("%q: hash %s: running containers would be recreated", mode, got)
		}
	}
	if specHash(inUserns("web")) == specHash(nginx()) {
		t.Fatal("declaring a user namespace must recreate the container")
	}
}

// Every sandbox has a range of its own, also one that a restarted agent or a
// failed removal left; a range is free again once its sandbox is gone.
func TestUsernsRangesDoNotOverlap(t *testing.T) {
	ctx := context.Background()
	f := newFake()
	f.handlers = []*criapi.RuntimeHandler{handler("", true)}
	e := NewEngine(f, nil, WithVolumeRoot(t.TempDir()))
	defer e.Close()
	if err := applySettled(ctx, e, []Spec{inUserns("a")}); err != nil {
		t.Fatal(err)
	}
	// Two sandboxes under one name: managed() reports only one of them.
	for _, base := range []uint32{usernsFirst + usernsSize, usernsFirst + 3*usernsSize} {
		id := f.id("pod")
		f.pods[id] = &criapi.PodSandbox{Id: id, Metadata: &criapi.PodSandboxMetadata{Name: "a"}, Labels: map[string]string{labelManaged: "true", labelUserns: usernsLabel(base)}}
	}
	again := NewEngine(f, nil, WithVolumeRoot(t.TempDir()))
	defer again.Close()
	if err := applySettled(ctx, again, []Spec{inUserns("a"), inUserns("b")}); err != nil {
		t.Fatal(err)
	}
	wantBase(t, f, "a", usernsFirst)
	wantBase(t, f, "b", usernsFirst+2*usernsSize)
	if err := again.Apply(ctx, []Spec{inUserns("b"), inUserns("c")}); err != nil { // a goes
		t.Fatal(err)
	}
	wantBase(t, f, "b", usernsFirst+2*usernsSize)
	if ns := usernsOf(t, f, "c"); ns.Uids[0].HostId == usernsFirst+2*usernsSize {
		t.Fatalf("c shares b's range: %+v", ns.Uids[0])
	}
}

func TestUsernsRangesExhausted(t *testing.T) {
	f := newFake()
	f.handlers = []*criapi.RuntimeHandler{handler("", true)}
	for base := uint32(usernsFirst); base < usernsEnd; base += usernsSize {
		f.pods[usernsLabel(base)] = &criapi.PodSandbox{Labels: map[string]string{labelManaged: "true", labelUserns: usernsLabel(base)}}
	}
	e := NewEngine(f, nil)
	defer e.Close()
	if ns, err := e.allocUserns(context.Background(), inUserns("a")); err == nil {
		t.Fatalf("got %+v", ns)
	}
	delete(f.pods, usernsLabel(usernsEnd-usernsSize))
	if ns, err := e.allocUserns(context.Background(), inUserns("a")); err != nil || ns.Uids[0].HostId != usernsEnd-usernsSize {
		t.Fatalf("got %+v, %v, want the last range", ns, err)
	}
}

// The node's default runtime is used if it can, else another that says so. A
// handler without a features report is never used.
func TestUsernsRuntimeHandler(t *testing.T) {
	for _, c := range []struct {
		handlers []*criapi.RuntimeHandler
		want     string // "none" = refused
	}{
		{[]*criapi.RuntimeHandler{handler("crun", true), handler("", true), handler("runc", true)}, ""},
		{[]*criapi.RuntimeHandler{handler("", false), handler("runc", true), handler("crun", true), handler("youki", false), handler("sysbox", true)}, "crun"},
		{[]*criapi.RuntimeHandler{handler("", false), {Name: "kata"}, handler("youki", false)}, "none"},
		{nil, "none"},
	} {
		f := newFake()
		f.handlers = c.handlers
		e := NewEngine(f, nil, WithVolumeRoot(t.TempDir()))
		defer e.Close()
		err := applySettled(context.Background(), e, []Spec{inUserns("web")})
		if c.want == "none" {
			if err == nil || !strings.Contains(err.Error(), "ID-mapped mounts") || len(f.pods) != 0 {
				t.Fatalf("%v: err %v, %d sandboxes", c.handlers, err, len(f.pods))
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if got := f.sandboxes[f.podOf("web")].RuntimeHandler; got != c.want {
			t.Fatalf("handler %q, want %q", got, c.want)
		}
	}
}

// A node that cannot give the container its user namespace keeps the one that
// runs, and does not run the new one without.
func TestUsernsRefusalKeepsTheRunningContainer(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	f := newFake()
	e := NewEngine(f, nil, WithVolumeRoot(root))
	defer e.Close()
	s := nginx()
	s.Volumes = []string{"data:/data"}
	if err := applySettled(ctx, e, []Spec{s}); err != nil {
		t.Fatal(err)
	}
	id := f.byName("web").Id
	s.UserNamespace = UserNamespacePod
	refused := func(why string) {
		t.Helper()
		err := e.Apply(ctx, []Spec{s})
		if err == nil || !strings.Contains(err.Error(), why) {
			t.Fatalf("err = %v, want %q", err, why)
		}
		if c := f.byName("web"); c == nil || c.Id != id || c.State != criapi.ContainerState_CONTAINER_RUNNING {
			t.Fatalf("the running container is now %+v", c)
		}
	}
	refused("no OCI runtime")

	f.handlers = []*criapi.RuntimeHandler{handler("", true)}
	was := usernsOpenPath
	usernsOpenPath = func(string) (bool, error) { return true, nil }
	defer func() { usernsOpenPath = was }()
	refused("chmod o-rwx " + root)

	usernsOpenPath = was
	if err := e.Apply(ctx, []Spec{s}); err != nil {
		t.Fatal(err)
	}
	wantBase(t, f, "web", usernsFirst)
}

func TestOpenToOthers(t *testing.T) {
	// Not t.TempDir: its parent is 0700, under which everything is closed.
	top := ""
	for _, in := range []string{os.TempDir(), "/tmp", "/var/tmp", "/dev/shm"} {
		if open, err := openToOthers(in); err != nil || !open {
			continue
		}
		if d, err := os.MkdirTemp(in, "open-to-others"); err == nil {
			t.Cleanup(func() { os.RemoveAll(d) })
			top = d
			break
		}
	}
	if top == "" {
		t.Skip("no writable directory here that is open to others")
	}
	parent := filepath.Join(top, "p")
	dir := filepath.Join(parent, "volumes")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{top, parent, dir} {
		if err := os.Chmod(d, 0o755); err != nil { // whatever the umask
			t.Fatal(err)
		}
	}
	for _, d := range []string{parent, dir} {
		if open, err := openToOthers(dir); err != nil || !open {
			t.Fatalf("all 0755: open %v, %v", open, err)
		}
		if err := os.Chmod(d, 0o750); err != nil {
			t.Fatal(err)
		}
		if open, err := openToOthers(dir); err != nil || open {
			t.Fatalf("%s closed: open %v, %v", d, open, err)
		}
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(top, "link")
	if err := os.Symlink("/", link); err != nil {
		t.Fatal(err)
	}
	if open, err := openToOthers(link); err != nil || !open {
		t.Fatalf("a link to /: open %v, %v", open, err)
	}
	if _, err := openToOthers(filepath.Join(top, "none")); err == nil {
		t.Fatal("a missing directory is no error")
	}
}

// A volume root the agent makes is closed to other users.
func TestVolumeRootCreatedPrivate(t *testing.T) {
	root := filepath.Join(t.TempDir(), "a", "volumes")
	e := NewEngine(newFake(), nil, WithVolumeRoot(root+"/"))
	defer e.Close()
	for range 2 {
		if _, err := e.ensureVolumes([]Volume{{Name: "d", ContainerPath: "/d"}}, nil); err != nil {
			t.Fatal(err)
		}
	}
	if fi, err := os.Stat(root); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("volume root: %v, %v", fi, err)
	}
}

func TestUsernsValidate(t *testing.T) {
	for _, m := range []string{"private", "Pod", "node", " "} {
		s := nginx()
		s.UserNamespace = m
		if s.Validate() == nil {
			t.Errorf("user_namespace %q accepted", m)
		}
	}
	s := inUserns("web")
	s.Capabilities = []string{"IPC_LOCK"}
	if s.Validate() == nil {
		t.Error("a capability that would have no effect accepted")
	}
	s.UserNamespace = UserNamespaceHost
	if err := s.Validate(); err != nil {
		t.Error(err)
	}
}

// A program that does not work in a user namespace: with a deadline the node goes
// back to the container without one.
func TestRollbackOfDeclaringUserns(t *testing.T) {
	rt := newRolloutTest(t)
	rt.f.handlers = []*criapi.RuntimeHandler{handler("", true)}
	rt.apply(version("web:1", 1))
	rt.after(healthyAfter)
	s := version("web:1", 2)
	s.UserNamespace = UserNamespacePod
	rt.apply(s)
	wantBase(t, rt.f, "web", usernsFirst)
	for range 60 {
		if c := rt.f.byName("web"); usernsOf(t, rt.f, "web") != nil && c.State == criapi.ContainerState_CONTAINER_RUNNING {
			rt.f.crash("web", 3, "Error", rt.clock, rt.clock)
		}
		rt.after(time.Second)
	}
	rt.wantRuns("web:1")
	rt.wantUpdate(UpdateRolledBack, "")
	if ns := usernsOf(t, rt.f, "web"); ns != nil {
		t.Fatalf("went back into %+v", ns)
	}
}

// An update that this node cannot give its user namespace has not begun.
func TestUpdateWithUnsupportedUsernsHasNotBegun(t *testing.T) {
	rt := newRolloutTest(t)
	rt.apply(version("web:1", 1))
	rt.after(healthyAfter)
	s := version("web:2", 2)
	s.UserNamespace = UserNamespacePod
	rt.f.images["web:2"] = true
	_ = rt.e.Apply(context.Background(), []Spec{s})
	rt.wantRuns("web:1")
	rt.wantUpdate(UpdatePending, "no OCI runtime")
}

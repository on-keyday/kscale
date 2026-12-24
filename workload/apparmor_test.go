package workload

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
)

// apparmorSys is a /sys with what the kernel says about AppArmor: whether it is enabled
// and the loaded profiles, each "" for a file that is not there.
func apparmorSys(t *testing.T, enabled, profiles string) string {
	t.Helper()
	root := t.TempDir()
	for name, content := range map[string]string{
		"module/apparmor/parameters/enabled": enabled, "kernel/security/apparmor/profiles": profiles,
	} {
		p := filepath.Join(root, name)
		if content == "" {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// A declared profile reaches CRI by its bare name in the field that replaced the deprecated
// string; without one the request says nothing about AppArmor, as before the field.
func TestApparmorProfilePassedToCRI(t *testing.T) {
	for _, name := range []string{"", "kscale-nested"} {
		f := newFake()
		e := NewEngine(f, nil, WithVolumeRoot(t.TempDir()))
		defer e.Close()
		e.sysRoot = apparmorSys(t, "Y\n", "kscale-nested (enforce)\n")
		s := nginx()
		s.ApparmorProfile = name
		if err := applySettled(context.Background(), e, []Spec{s}); err != nil {
			t.Fatal(err)
		}
		sc := f.linux[f.byName("web").Id].SecurityContext
		if sc.ApparmorProfile != "" {
			t.Errorf("%q: the deprecated field is set: %q", name, sc.ApparmorProfile)
		}
		if name == "" {
			if sc.Apparmor != nil {
				t.Errorf("profile %+v without a declared one", sc.Apparmor)
			}
			continue
		}
		if p := sc.Apparmor; p == nil || p.ProfileType != criapi.SecurityProfile_Localhost || p.LocalhostRef != name {
			t.Errorf("%q: profile in the CRI request: %+v", name, p)
		}
		if sc.Seccomp == nil || sc.Seccomp.ProfileType != criapi.SecurityProfile_RuntimeDefault {
			t.Errorf("%q: seccomp profile %+v", name, sc.Seccomp)
		}
	}
}

func TestApparmorProfileNames(t *testing.T) {
	for _, name := range []string{"", "kscale-nested", "kscale-runner_v1.2", "kscale-" + strings.Repeat("a", 120)} {
		s := nginx()
		s.ApparmorProfile = name
		if err := s.Validate(); err != nil {
			t.Errorf("%q: %v", name, err)
		}
	}
	for _, name := range []string{
		"unconfined", "runtime/default", "cri-containerd.apparmor.d", "nested", "kscale-", "kscale", "Kscale-x",
		"localhost/kscale-x", "/usr/bin/kscale-x", "kscale-x//&unconfined", "kscale-x//child", ":ns:kscale-x",
		"kscale-x (enforce)", "kscale-x\n", " kscale-x", "kscale-" + strings.Repeat("a", 121),
	} {
		s := nginx()
		s.ApparmorProfile = name
		if s.Validate() == nil {
			t.Errorf("%q accepted", name)
		}
	}
}

// Without the field the hash is the one from before it existed (TestSeccompHash's), so an
// agent upgrade recreates nothing; another profile recreates the container.
func TestApparmorProfileHash(t *testing.T) {
	s := nginx()
	if got := specHash(s); got != "c4458603a076274d3595873055114d66" {
		t.Fatalf("hash without a profile = %s: running containers would be recreated", got)
	}
	a, b := s, s
	a.ApparmorProfile, b.ApparmorProfile = "kscale-a", "kscale-b"
	if specHash(s) == specHash(a) || specHash(a) == specHash(b) {
		t.Fatal("the profiles must hash apart: a change must recreate the container")
	}
}

// A node that is known not to have the profile keeps the container that runs and says why;
// the new one is created once the profile is there, or once the agent cannot tell.
func TestMissingApparmorProfileKeepsTheRunningContainer(t *testing.T) {
	ctx := context.Background()
	for what, then := range map[string]string{
		"loaded":                apparmorSys(t, "Y\n", "other (enforce)\nkscale-nested (complain)\n"),
		"list cannot be opened": apparmorSys(t, "Y\n", ""),
	} {
		f := newFake()
		e := NewEngine(f, nil, WithVolumeRoot(t.TempDir()))
		defer e.Close()
		if err := applySettled(ctx, e, []Spec{nginx()}); err != nil {
			t.Fatal(err)
		}
		id := f.byName("web").Id
		s := nginx()
		s.ApparmorProfile = "kscale-nested"
		for _, c := range []struct{ enabled, profiles, why string }{
			{"", "", "without AppArmor"},
			{"N\n", "", "without AppArmor"},
			{"Y\n", "kscale-nested2 (enforce)\nkscale-nested//child (enforce)\n", "not loaded"},
		} {
			e.sysRoot = apparmorSys(t, c.enabled, c.profiles)
			if err := applySettled(ctx, e, []Spec{s}); err == nil || !strings.Contains(err.Error(), c.why) {
				t.Errorf("%+v: %v", c, err)
			}
			wantProblem(t, e, "web", AreaContainer, ReasonApparmorProfileFailed, c.why)
			if got := f.byName("web"); got == nil || got.Id != id || got.State != criapi.ContainerState_CONTAINER_RUNNING {
				t.Fatalf("%+v: the running container was touched: %+v", c, got)
			}
		}
		e.sysRoot = then
		if err := e.Converge(ctx); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if f.byName("web").Id == id {
			t.Errorf("%s: not recreated", what)
		}
	}
}

// An update to a profile that the node does not have has not begun, and the last healthy
// declaration runs meanwhile, also if its container had to be made again.
func TestUpdateWithMissingApparmorProfileHasNotBegun(t *testing.T) {
	for _, exited := range []bool{false, true} {
		rt := newRolloutTest(t)
		rt.e.sysRoot = apparmorSys(t, "Y\n", "other (enforce)\n")
		rt.apply(version("web:1", 1))
		rt.after(healthyAfter)
		rt.f.images["web:2"] = true
		if exited {
			rt.f.crash("web", 1, "Error", rt.clock, rt.clock)
		}
		s := version("web:2", 2)
		s.ApparmorProfile = "kscale-nested"
		if err := rt.e.Apply(context.Background(), []Spec{s}); err == nil {
			t.Fatal("no error")
		}
		rt.advance(restartBackoffBase)
		_ = rt.e.Converge(context.Background())
		rt.wantRuns("web:1")
		rt.wantUpdate(UpdatePending, `not begun: apparmor profile "kscale-nested"`)

		rt.e.sysRoot = apparmorSys(t, "Y\n", "kscale-nested (enforce)\n")
		if err := rt.e.Converge(context.Background()); err != nil {
			t.Fatal(err)
		}
		rt.wantRuns("web:2")
	}
}

package workload

import (
	"context"
	"strings"
	"testing"

	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
)

func withSecret(value, tag string) Spec {
	s := nginx()
	s.SecretEnv = []string{"API_KEY=api"}
	s.Secrets = map[string]Secret{"api": {Value: value, Tag: tag}}
	return s
}

func TestSecretEnvInjected(t *testing.T) {
	f := newFake()
	e := NewEngine(f, nil, WithVolumeRoot(t.TempDir()))
	defer e.Close()
	if err := applySettled(context.Background(), e, []Spec{withSecret("s3cret", "t1")}); err != nil {
		t.Fatal(err)
	}
	c := f.byName("web")
	env := envMap(f.envs[c.Id])
	if env["API_KEY"] != "s3cret" || env["TZ"] != "UTC" {
		t.Fatalf("env = %v", env)
	}
	for k, v := range c.Labels {
		if strings.Contains(v, "s3cret") || strings.Contains(k, "s3cret") {
			t.Fatalf("label %s=%s holds the value", k, v)
		}
	}
}

// A changed value (a new tag from the control plane) recreates the container
// with the new value; the same tag leaves it alone.
func TestSecretRotationRecreates(t *testing.T) {
	f := newFake()
	e := NewEngine(f, nil, WithVolumeRoot(t.TempDir()))
	defer e.Close()
	ctx := context.Background()
	if err := applySettled(ctx, e, []Spec{withSecret("old", "t1")}); err != nil {
		t.Fatal(err)
	}
	first := f.byName("web").Id
	if err := applySettled(ctx, e, []Spec{withSecret("old", "t1")}); err != nil {
		t.Fatal(err)
	}
	if f.byName("web").Id != first {
		t.Fatal("re-applying the same secret recreated the container")
	}
	if err := applySettled(ctx, e, []Spec{withSecret("new", "t2")}); err != nil {
		t.Fatal(err)
	}
	c := f.byName("web")
	if c.Id == first {
		t.Fatal("a rotated secret did not recreate the container")
	}
	if env := envMap(f.envs[c.Id]); env["API_KEY"] != "new" {
		t.Fatalf("recreated with API_KEY=%q", env["API_KEY"])
	}
}

// The hash depends on the tag only, never on the value: the label on the node is
// no digest of the plaintext, keyed or not.
func TestSpecHashUsesTagNotValue(t *testing.T) {
	if specHash(withSecret("a", "t1")) != specHash(withSecret("b", "t1")) {
		t.Fatal("the value itself entered the hash")
	}
	if specHash(withSecret("a", "t1")) == specHash(withSecret("a", "t2")) {
		t.Fatal("a new tag did not change the hash")
	}
	if specHash(withSecret("a", "t1")) == specHash(nginx()) {
		t.Fatal("secret_env did not change the hash")
	}
	// Specs from before secret_env keep their hash.
	s := nginx()
	s.Secrets = map[string]Secret{"unused": {Value: "x", Tag: "y"}}
	if specHash(s) != specHash(nginx()) {
		t.Fatal("secrets without secret_env changed the hash")
	}
}

// A referenced secret the control plane did not send (deleted, or never
// declared) fails the create, and a running container is left running.
func TestMissingSecretKeepsRunningContainer(t *testing.T) {
	f := newFake()
	e := NewEngine(f, nil, WithVolumeRoot(t.TempDir()))
	defer e.Close()
	ctx := context.Background()

	fresh := nginx()
	fresh.SecretEnv = []string{"API_KEY=api"}
	if err := applySettled(ctx, e, []Spec{fresh}); err == nil || !strings.Contains(err.Error(), `"api" does not exist`) {
		t.Fatalf("missing secret: err = %v", err)
	}
	if len(f.ctrs) != 0 {
		t.Fatal("container created without its secret")
	}

	if err := applySettled(ctx, e, []Spec{withSecret("v", "t1")}); err != nil {
		t.Fatal(err)
	}
	running := f.byName("web").Id
	if err := applySettled(ctx, e, []Spec{fresh}); err == nil {
		t.Fatal("deleting the secret was not reported")
	}
	c := f.byName("web")
	if c == nil || c.Id != running || c.State != criapi.ContainerState_CONTAINER_RUNNING {
		t.Fatalf("running container was touched: %+v", c)
	}
}

// A limit lowered while the referenced secret is missing still reaches the
// running container, which the missing secret keeps from being recreated.
func TestMissingSecretStillSyncsLimits(t *testing.T) {
	f := newFake()
	e := NewEngine(f, nil, WithVolumeRoot(t.TempDir()))
	defer e.Close()
	ctx := context.Background()
	s := withSecret("v", "t1")
	s.MemoryLimitBytes = 128 * mib
	if err := applySettled(ctx, e, []Spec{s}); err != nil {
		t.Fatal(err)
	}
	running := f.byName("web").Id
	s.Secrets = nil
	s.MemoryLimitBytes = 64 * mib
	if err := applySettled(ctx, e, []Spec{s}); err == nil {
		t.Fatal("the missing secret was not reported")
	}
	if c := f.byName("web"); c.Id != running {
		t.Fatalf("running container was replaced: %+v", c)
	}
	if n := len(f.updates); n == 0 || f.updates[n-1].ContainerId != running || f.updates[n-1].Linux.MemoryLimitInBytes != 64*mib {
		t.Fatalf("lowered limit not applied while the secret is missing: %+v", f.updates)
	}
}

func TestParseSecretEnv(t *testing.T) {
	for _, v := range []string{"API_KEY", "=api", "K=", "1K=api", "K=-api", "K=a/b", "K=a b", "K=" + strings.Repeat("a", 129)} {
		if _, err := ParseSecretEnv([]string{v}); err == nil {
			t.Errorf("%q accepted", v)
		}
	}
	got, err := ParseSecretEnv([]string{"API_KEY=strata.api-key_1", "DB=db"})
	if err != nil || len(got) != 2 || got[0] != (SecretEnv{Key: "API_KEY", Name: "strata.api-key_1"}) || got[1] != (SecretEnv{Key: "DB", Name: "db"}) {
		t.Fatalf("valid: %+v, %v", got, err)
	}
	if s := nginx(); func() error { s.SecretEnv = []string{"bad"}; return s.Validate() }() == nil {
		t.Fatal("Validate accepted a malformed secret_env")
	}
	if names := SecretNames([]string{"A=x", "B=y", "C=x", "bad"}, []string{"/k=z", "/l=y", "bad"}, "pull"); strings.Join(names, ",") != "x,y,z,pull" {
		t.Fatalf("SecretNames = %v", names)
	}
}

func TestValidateSecret(t *testing.T) {
	if err := ValidateSecret("api", "s3cret"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ name, value string }{
		{"", "v"}, {"a/b", "v"}, {"api", ""}, {"api", "a\x00b"}, {"api", "\xff"},
		{"api", strings.Repeat("x", MaxSecretBytes+1)},
	} {
		if err := ValidateSecret(c.name, c.value); err == nil {
			t.Errorf("%q=%q accepted", c.name, c.value)
		}
	}
}

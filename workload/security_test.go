package workload

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
)

func envMap(kvs []*criapi.KeyValue) map[string]string {
	m := map[string]string{}
	for _, kv := range kvs {
		m[kv.Key] = kv.Value
	}
	return m
}

func TestCapabilitiesPassedToCRI(t *testing.T) {
	f := newFake()
	e := NewEngine(f, nil, WithVolumeRoot(t.TempDir()))
	defer e.Close()
	s := nginx()
	s.Capabilities = []string{"IPC_LOCK", "SYS_RESOURCE"}
	if err := applySettled(context.Background(), e, []Spec{s}); err != nil {
		t.Fatal(err)
	}
	lc := f.linux[f.byName("web").Id]
	if lc == nil || lc.SecurityContext == nil || lc.SecurityContext.Capabilities == nil {
		t.Fatalf("no capabilities in the CRI request: %+v", lc)
	}
	if got := strings.Join(lc.SecurityContext.Capabilities.AddCapabilities, ","); got != "IPC_LOCK,SYS_RESOURCE" {
		t.Fatalf("add_capabilities = %s", got)
	}
	if lc.SecurityContext.Privileged {
		t.Fatal("capabilities must not make the container privileged")
	}
}

// Every container states its seccomp profile, and only what was declared besides.
func TestSeccompPassedToCRI(t *testing.T) {
	for mode, want := range map[string]criapi.SecurityProfile_ProfileType{
		"":                    criapi.SecurityProfile_RuntimeDefault,
		SeccompRuntimeDefault: criapi.SecurityProfile_RuntimeDefault,
		SeccompUnconfined:     criapi.SecurityProfile_Unconfined,
	} {
		f := newFake()
		e := NewEngine(f, nil, WithVolumeRoot(t.TempDir()))
		defer e.Close()
		s := nginx()
		s.Seccomp = mode
		if err := applySettled(context.Background(), e, []Spec{s}); err != nil {
			t.Fatal(err)
		}
		c := f.byName("web")
		lc := f.linux[c.Id]
		if lc == nil || lc.SecurityContext == nil || lc.SecurityContext.Seccomp == nil {
			t.Fatalf("%q: no seccomp profile in the CRI request: %+v", mode, lc)
		}
		sc := lc.SecurityContext
		if sc.Seccomp.ProfileType != want || c.Labels[labelSeccomp] != s.seccompMode() {
			t.Fatalf("%q: profile %v, label %q", mode, sc.Seccomp.ProfileType, c.Labels[labelSeccomp])
		}
		if sc.Capabilities != nil || sc.NoNewPrivs || lc.Resources == nil || !limitsFromCRI(lc.Resources).IsZero() {
			t.Fatalf("%q: more than the profile is set: %+v", mode, lc)
		}
	}
}

// RuntimeDefault is the enum's zero, so its message is empty: it must still be
// on the wire, or the runtime would see no profile and run unconfined.
func TestSeccompDefaultIsOnTheWire(t *testing.T) {
	b, err := linuxConfig(nginx(), nil).Append(nil)
	if err != nil {
		t.Fatal(err)
	}
	var got criapi.LinuxContainerConfig
	if err := got.Decode(b); err != nil {
		t.Fatal(err)
	}
	if got.SecurityContext == nil || got.SecurityContext.Seccomp == nil {
		t.Fatalf("decoded %+v: the profile was not encoded", got.SecurityContext)
	}
}

func TestSeccompModesRejected(t *testing.T) {
	for _, m := range []string{"RuntimeDefault", "runtime/default", "Unconfined", "localhost", "none", " "} {
		s := nginx()
		s.Seccomp = m
		if s.Validate() == nil {
			t.Errorf("seccomp %q accepted", m)
		}
	}
}

// Without the field the hash is the one from before it existed (a constant from
// that build), so an agent upgrade recreates nothing; each declared mode differs.
func TestSeccompHash(t *testing.T) {
	s := nginx()
	if got := specHash(s); got != "c4458603a076274d3595873055114d66" {
		t.Fatalf("hash without seccomp = %s: running containers would be recreated", got)
	}
	rd, un := s, s
	rd.Seccomp, un.Seccomp = SeccompRuntimeDefault, SeccompUnconfined
	if specHash(s) == specHash(rd) || specHash(s) == specHash(un) || specHash(rd) == specHash(un) {
		t.Fatal("the seccomp modes must hash apart: a change must recreate the container")
	}
}

// Containers run as root, by default without a user namespace: a capability like SYS_ADMIN
// owns the node, so only an allowlist is accepted.
func TestCapabilitiesOutsideAllowlistRejected(t *testing.T) {
	for _, c := range []string{"SYS_ADMIN", "NET_ADMIN", "ALL", "CAP_IPC_LOCK", "ipc_lock", ""} {
		s := nginx()
		s.Capabilities = []string{c}
		if err := s.Validate(); err == nil {
			t.Errorf("capability %q accepted", c)
		}
	}
}

func TestStopTimeoutDefaultAndOverride(t *testing.T) {
	f := newFake()
	e := NewEngine(f, nil, WithVolumeRoot(t.TempDir()))
	defer e.Close()
	ctx := context.Background()
	s := nginx()
	s.StopTimeout = 30
	if err := applySettled(ctx, e, []Spec{s}); err != nil {
		t.Fatal(err)
	}
	s.Image = "nginx:2" // recreate: the old container is stopped with the spec's grace
	if err := applySettled(ctx, e, []Spec{s}); err != nil {
		t.Fatal(err)
	}
	if err := applySettled(ctx, e, nil); err != nil { // removal: no spec left, so the default
		t.Fatal(err)
	}
	if len(f.stops) != 2 || f.stops[0] != 30 || f.stops[1] != DefaultStopTimeout {
		t.Fatalf("stop timeouts = %v, want [30 %d]", f.stops, DefaultStopTimeout)
	}
}

func TestStopTimeoutDoesNotChangeHash(t *testing.T) {
	s := nginx()
	withTimeout := s
	withTimeout.StopTimeout = 30
	if specHash(s) != specHash(withTimeout) {
		t.Fatal("stop_timeout changes how a container is stopped, not how it runs; it must not force a recreate")
	}
	withCaps := s
	withCaps.Capabilities = []string{"IPC_LOCK"}
	withEnvFile := s
	withEnvFile.EnvFiles = []string{"K=v/f"}
	if specHash(s) == specHash(withCaps) || specHash(s) == specHash(withEnvFile) || specHash(withCaps) == specHash(withEnvFile) {
		t.Fatal("capabilities and env_files must change the hash, distinctly")
	}
}

func writeSecret(t *testing.T, root, vol, name, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(root, vol), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, vol, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestEnvFilesInjected(t *testing.T) {
	root := t.TempDir()
	writeSecret(t, root, "sec", "api_key", "s3cret\n")
	f := newFake()
	e := NewEngine(f, nil, WithVolumeRoot(root))
	defer e.Close()
	s := nginx()
	s.EnvFiles = []string{"API_KEY=sec/api_key"}
	if err := applySettled(context.Background(), e, []Spec{s}); err != nil {
		t.Fatal(err)
	}
	env := envMap(f.envs[f.byName("web").Id])
	if env["API_KEY"] != "s3cret" || env["TZ"] != "UTC" {
		t.Fatalf("env = %v", env)
	}
}

// A container sharing the volume could replace the file with a symlink to a host
// file; the agent must not read through it.
func TestEnvFileSymlinkOutOfVolumeRefused(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "shadow")
	if err := os.WriteFile(outside, []byte("host secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "sec"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "sec", "api_key")); err != nil {
		t.Fatal(err)
	}
	f := newFake()
	e := NewEngine(f, nil, WithVolumeRoot(root))
	defer e.Close()
	s := nginx()
	s.EnvFiles = []string{"API_KEY=sec/api_key"}
	if err := applySettled(context.Background(), e, []Spec{s}); err == nil {
		t.Fatal("env file symlinked out of its volume was read")
	}
	if len(f.ctrs) != 0 {
		t.Fatal("container created with an escaped env file")
	}
}

func TestEnvFileMissingOrTooLargeFails(t *testing.T) {
	root := t.TempDir()
	writeSecret(t, root, "sec", "big", strings.Repeat("x", maxEnvFileBytes+1))
	for _, ref := range []string{"K=sec/absent", "K=sec/big", "K=novol/x"} {
		f := newFake()
		e := NewEngine(f, nil, WithVolumeRoot(root))
		s := nginx()
		s.EnvFiles = []string{ref}
		if err := applySettled(context.Background(), e, []Spec{s}); err == nil {
			t.Errorf("%s: apply succeeded", ref)
		}
		if len(f.ctrs) != 0 {
			t.Errorf("%s: container created", ref)
		}
		e.Close()
	}
}

func TestParseEnvFilesRejects(t *testing.T) {
	for _, v := range []string{
		"API_KEY", "=sec/x", "K=sec", "K=sec/", "K=/sec/x", "K=../sec/x", "K=sec/../x",
		"K=sec/./x", "K=Sec/x", "1K=sec/x", "K-1=sec/x", "K=sec//x",
	} {
		if _, err := ParseEnvFiles([]string{v}); err == nil {
			t.Errorf("%q accepted", v)
		}
	}
	got, err := ParseEnvFiles([]string{"API_KEY=strata-secrets/api_key", "_X2=v/a/b"})
	if err != nil || len(got) != 2 || got[0] != (EnvFile{Key: "API_KEY", Volume: "strata-secrets", Path: "api_key"}) ||
		got[1] != (EnvFile{Key: "_X2", Volume: "v", Path: "a/b"}) {
		t.Fatalf("valid env files: %+v, %v", got, err)
	}
}

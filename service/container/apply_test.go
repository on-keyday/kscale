package container_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/service/container"
)

// TestApplyRejectsHostMounts: the control plane refuses a raw hostPath mount at
// apply time and stores nothing; a volume spec goes through.
func TestApplyRejectsHostMounts(t *testing.T) {
	ctx := context.Background()
	s := &container.Service{Handlers: container.New()}
	_, err := s.Apply(ctx, &pbaccess.ResourceContainerActionApplyArgsDTO{
		Name: "evil", Node: "*", Image: "busybox:1.37", Mounts: []string{"/:/host"},
	})
	if err == nil || !strings.Contains(err.Error(), "hostPath mounts are not allowed") {
		t.Fatalf("hostPath mount accepted (err=%v)", err)
	}
	if len(s.Desired()) != 0 {
		t.Fatalf("rejected spec was stored: %+v", s.Desired())
	}
	if _, err := s.Apply(ctx, &pbaccess.ResourceContainerActionApplyArgsDTO{
		Name: "ok", Node: "*", Image: "busybox:1.37", Volumes: []string{"data:/data"},
	}); err != nil {
		t.Fatalf("volume spec rejected: %v", err)
	}
	if d := s.Desired(); len(d) != 1 || d[0].Volumes[0] != "data:/data" {
		t.Fatalf("volume spec not stored intact: %+v", d)
	}
}

// TestApplyDevices: a malformed device name is refused at apply time; a CDI name
// is stored intact and comes back from Get.
func TestApplyDevices(t *testing.T) {
	ctx := context.Background()
	s := &container.Service{Handlers: container.New()}
	_, err := s.Apply(ctx, &pbaccess.ResourceContainerActionApplyArgsDTO{
		Name: "bad", Node: "*", Image: "busybox:1.37", Devices: []string{"/dev/nvidia0"},
	})
	if err == nil || !strings.Contains(err.Error(), "CDI name") {
		t.Fatalf("malformed device accepted (err=%v)", err)
	}
	if len(s.Desired()) != 0 {
		t.Fatalf("rejected spec was stored: %+v", s.Desired())
	}
	if _, err := s.Apply(ctx, &pbaccess.ResourceContainerActionApplyArgsDTO{
		Name: "llm", Node: "*", Image: "llama:cuda", Devices: []string{"nvidia.com/gpu=all"},
	}); err != nil {
		t.Fatalf("CDI device rejected: %v", err)
	}
	got, err := s.Get(ctx, &pbaccess.ResourceContainerActionGetArgsDTO{Name: "llm"})
	if err != nil || len(got.Devices) != 1 || got.Devices[0] != "nvidia.com/gpu=all" {
		t.Fatalf("device not stored intact: %+v, %v", got, err)
	}
}

// TestApplySecurityFields: a capability outside the allowlist and a malformed env
// file reference are refused at apply time; valid ones are stored intact.
func TestApplySecurityFields(t *testing.T) {
	ctx := context.Background()
	s := &container.Service{Handlers: container.New()}
	for _, bad := range []*pbaccess.ResourceContainerActionApplyArgsDTO{
		{Name: "caps", Node: "*", Image: "x", Capabilities: []string{"SYS_ADMIN"}},
		{Name: "seccomp", Node: "*", Image: "x", Seccomp: "none"},
		{Name: "userns", Node: "*", Image: "x", UserNamespace: "private"},
		{Name: "usernscap", Node: "*", Image: "x", UserNamespace: "pod", Capabilities: []string{"IPC_LOCK"}},
		{Name: "runasname", Node: "*", Image: "x", RunAs: "app"},
		{Name: "nnp", Node: "*", Image: "x", NoNewPrivs: "yes"},
		{Name: "secretfile", Node: "*", Image: "x", SecretFiles: []string{"key=api"}},
		{Name: "pullsecret", Node: "*", Image: "x", ImagePullSecret: "user:password"},
		{Name: "envf", Node: "*", Image: "x", EnvFiles: []string{"API_KEY=../etc/shadow"}},
		{Name: "dnsname", Node: "*", Image: "x", Network: "pod", Dns: []string{"resolver.example"}},
		{Name: "dnsclosed", Node: "*", Image: "x", Network: "pod", Dns: []string{"198.51.100.53"}, Egress: []string{"tcp:203.0.113.0/24:443"}},
	} {
		if _, err := s.Apply(ctx, bad); err == nil {
			t.Errorf("%s: accepted", bad.Name)
		}
	}
	if len(s.Desired()) != 0 {
		t.Fatalf("rejected spec was stored: %+v", s.Desired())
	}
	if _, err := s.Apply(ctx, &pbaccess.ResourceContainerActionApplyArgsDTO{
		Name: "strata", Node: "*", Image: "x", Capabilities: []string{"IPC_LOCK"}, Seccomp: "unconfined",
		EnvFiles: []string{"API_KEY=strata-secrets/api_key"}, StopTimeout: 30,
		RunAs: "1000:0", NoNewPrivs: "false", ReadonlyRootfs: true,
	}); err != nil {
		t.Fatalf("valid spec rejected: %v", err)
	}
	got, err := s.Get(ctx, &pbaccess.ResourceContainerActionGetArgsDTO{Name: "strata"})
	if err != nil || len(got.Capabilities) != 1 || len(got.EnvFiles) != 1 || got.StopTimeout != 30 || got.Seccomp != "unconfined" ||
		got.RunAs != "1000:0" || got.NoNewPrivs != "false" || !got.ReadonlyRootfs {
		t.Fatalf("not stored intact: %+v, %v", got, err)
	}
}

// TestApplyDNS: a server that the container's egress opens is stored intact.
func TestApplyDNS(t *testing.T) {
	ctx := context.Background()
	s := &container.Service{Handlers: container.New()}
	if _, err := s.Apply(ctx, &pbaccess.ResourceContainerActionApplyArgsDTO{
		Name: "web", Node: "*", Image: "x", Network: "pod", Dns: []string{"198.51.100.53"}, Egress: []string{"udp:198.51.100.53:53"},
	}); err != nil {
		t.Fatal(err)
	}
	if d := s.Desired(); len(d) != 1 || len(d[0].Dns) != 1 || d[0].Dns[0] != "198.51.100.53" {
		t.Fatalf("not stored intact: %+v", d)
	}
}

// TestApplySecretEnv: a malformed secret reference is refused at apply time; a
// well-formed one is stored as the name only (a missing secret is the node's
// error, not apply's: a container may be declared before its secret).
func TestApplySecretEnv(t *testing.T) {
	ctx := context.Background()
	s := &container.Service{Handlers: container.New()}
	if _, err := s.Apply(ctx, &pbaccess.ResourceContainerActionApplyArgsDTO{
		Name: "bad", Node: "*", Image: "busybox:1.37", SecretEnv: []string{"API_KEY"},
	}); err == nil || !strings.Contains(err.Error(), "secret env") {
		t.Fatalf("malformed secret_env accepted (err=%v)", err)
	}
	if _, err := s.Apply(ctx, &pbaccess.ResourceContainerActionApplyArgsDTO{
		Name: "app", Node: "*", Image: "busybox:1.37", SecretEnv: []string{"API_KEY=api"}, SecretFiles: []string{"/run/k=api"}, ImagePullSecret: "regcred",
	}); err != nil {
		t.Fatalf("secret_env rejected: %v", err)
	}
	got, err := s.Get(ctx, &pbaccess.ResourceContainerActionGetArgsDTO{Name: "app"})
	if err != nil || len(got.SecretEnv) != 1 || got.SecretEnv[0] != "API_KEY=api" || len(got.SecretFiles) != 1 || got.SecretFiles[0] != "/run/k=api" || got.ImagePullSecret != "regcred" {
		t.Fatalf("secret_env not stored intact: %+v, %v", got, err)
	}
}

// TestApplyRefusesContestedPeerPort: a peer port another pod container that
// may share the node already declares is refused; on another node, or after
// the other container gives it up, it is accepted.
func TestApplyRefusesContestedPeerPort(t *testing.T) {
	ctx := context.Background()
	s := &container.Service{Handlers: container.New()}
	apply := func(name, node string, peers ...string) error {
		_, err := s.Apply(ctx, &pbaccess.ResourceContainerActionApplyArgsDTO{
			Name: name, Node: node, Image: "busybox:1.37", Network: "pod", PeerPorts: peers,
		})
		return err
	}
	if err := apply("db", "workload/node1", "tcp:5432:app"); err != nil {
		t.Fatal(err)
	}
	// Re-applying the owner itself is fine.
	if err := apply("db", "workload/node1", "tcp:5432:app", "tcp:5432:report"); err != nil {
		t.Fatalf("owner re-apply: %v", err)
	}
	for _, node := range []string{"workload/node1", "node1", "node1.workload.dp.system.kscale.local", "*", "workload/*"} {
		if err := apply("aaa", node, "tcp:5432:app"); err == nil || !strings.Contains(err.Error(), `already declared by container "db"`) {
			t.Errorf("node %q: %v, want an already-declared error", node, err)
		}
	}
	if err := apply("aaa", "workload/node1", "udp:5432:app"); err != nil {
		t.Errorf("another proto: %v", err)
	}
	if err := apply("other", "workload/node2", "tcp:5432:app"); err != nil {
		t.Errorf("another node: %v", err)
	}
	if err := apply("db", "workload/node1"); err != nil {
		t.Fatal(err)
	}
	if err := apply("bbb", "workload/node1", "tcp:5432:app"); err != nil {
		t.Errorf("after the owner gave the port up: %v", err)
	}
}

// The apply of a container the push left out on some node answers with why;
// the apply of any other container does not, and neither does an apply the
// store refused (the record is about the stored spec, not the refused one).
func TestApplyReportsWithheldContainer(t *testing.T) {
	ctx := context.Background()
	s := &container.Service{Handlers: container.New(), Withheld: func(name string) []string {
		if name == "limited" {
			return []string{"workload/n1: the node's workload agent does not support memory_limit_bytes; update the agent"}
		}
		return nil
	}}
	_, err := s.Apply(ctx, &pbaccess.ResourceContainerActionApplyArgsDTO{Name: "limited", Node: "*", Image: "img", MemoryLimitBytes: 64 << 20})
	if err == nil || !strings.Contains(err.Error(), `container "limited" is stored but not sent to 1 node(s): workload/n1: `) {
		t.Fatalf("withheld container apply: %v", err)
	}
	if len(s.Desired()) != 1 {
		t.Fatal("withheld container was not stored")
	}
	if _, err := s.Apply(ctx, &pbaccess.ResourceContainerActionApplyArgsDTO{Name: "plain", Node: "*", Image: "img"}); err != nil {
		t.Fatalf("unrelated apply: %v", err)
	}
	s.ConfirmPush = func(uint64) error { return errors.New("push not confirmed") }
	_, err = s.Apply(ctx, &pbaccess.ResourceContainerActionApplyArgsDTO{Name: "limited", Node: "*", Image: "img"})
	if err == nil || strings.Contains(err.Error(), "not sent") {
		t.Fatalf("unconfirmed apply answered with a possibly stale withheld record: %v", err)
	}
}

// Get hands out a copy: the drift it adds must not reach the stored entry, which
// is pushed to the nodes and persisted.
func TestGetReturnsACopy(t *testing.T) {
	ctx := context.Background()
	s := &container.Service{Handlers: container.New()}
	if _, err := s.Apply(ctx, &pbaccess.ResourceContainerActionApplyArgsDTO{Name: "a", Node: "*", Image: "x"}); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(ctx, &pbaccess.ResourceContainerActionGetArgsDTO{Name: "a"})
	if err != nil || got.Image != "x" {
		t.Fatalf("got %+v, %v", got, err)
	}
	got.Drift = []string{"line"}
	if d := s.Desired(); len(d) != 1 || d[0].Drift != nil {
		t.Fatalf("the stored entry changed: %+v", d)
	}
}

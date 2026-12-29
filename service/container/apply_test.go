package container_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
	"github.com/on-keyday/kscale/service/container"
	"github.com/on-keyday/kscale/workload"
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
		{Name: "apparmor", Node: "*", Image: "x", ApparmorProfile: "unconfined"},
		{Name: "userns", Node: "*", Image: "x", UserNamespace: "private"},
		{Name: "usernscap", Node: "*", Image: "x", UserNamespace: "pod", Capabilities: []string{"IPC_LOCK"}},
		{Name: "runasname", Node: "*", Image: "x", RunAs: "app"},
		{Name: "nnp", Node: "*", Image: "x", NoNewPrivs: "yes"},
		{Name: "secretfile", Node: "*", Image: "x", SecretFiles: []string{"key=api"}},
		{Name: "pullsecret", Node: "*", Image: "x", ImagePullSecret: "user:password"},
		{Name: "handler", Node: "*", Image: "x", RuntimeHandler: "/usr/bin/runsc"},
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
		RunAs: "1000:0", NoNewPrivs: "false", ReadonlyRootfs: true, RuntimeHandler: "runsc", ApparmorProfile: "kscale-nested",
	}); err != nil {
		t.Fatalf("valid spec rejected: %v", err)
	}
	got, err := s.Get(ctx, &pbaccess.ResourceContainerActionGetArgsDTO{Name: "strata"})
	if err != nil || len(got.Capabilities) != 1 || len(got.EnvFiles) != 1 || got.StopTimeout != 30 || got.Seccomp != "unconfined" ||
		got.RunAs != "1000:0" || got.NoNewPrivs != "false" || !got.ReadonlyRootfs || got.RuntimeHandler != "runsc" ||
		got.ApparmorProfile != "kscale-nested" {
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

// The apply of a container that a node was sent without its DNS names succeeds and says
// so, beside the capacity notes; the warning is not stored. If another node was not sent
// the container at all, the apply fails, and its error has both.
func TestApplyWarnsOfEgressLeftOut(t *testing.T) {
	const warning = "sent to 1 node(s) without part of its egress: workload/n1: E"
	var withheld []string
	s := &container.Service{Handlers: container.New(),
		Withheld: func(string) []string { return withheld },
		EgressLeftOut: func(name string) []string {
			if name == "named" {
				return []string{"workload/n1: E"}
			}
			return nil
		},
		Nodes:    func() map[string]string { return map[string]string{"n1": "workload"} },
		HostSpec: func(string) *pbstat.HostSpecStat { return &pbstat.HostSpecStat{CpuCount: 1, MemoryTotal: 1 << 30} }}
	apply := func(name string) (*pbaccess.ResourceContainerActionApplyResponseDTO, error) {
		return s.Apply(context.Background(), &pbaccess.ResourceContainerActionApplyArgsDTO{Name: name, Node: "*", Image: "img", MemoryLimitBytes: 2 << 30})
	}
	resp, err := apply("named")
	if err != nil || len(resp.ApplyWarnings) != 1 || !strings.Contains(resp.ApplyWarnings[0], warning) || len(resp.CapacityNotes) == 0 {
		t.Errorf("named: %+v, %v", resp, err)
	}
	if resp, err := apply("plain"); err != nil || len(resp.ApplyWarnings) != 0 {
		t.Errorf("plain: %+v, %v", resp, err)
	}
	for _, it := range s.Desired() {
		if len(it.ApplyWarnings) != 0 {
			t.Errorf("%s is stored with warnings %q", it.Name, it.ApplyWarnings)
		}
	}
	withheld = []string{"workload/n2: W"}
	if _, err := apply("named"); err == nil || !strings.Contains(err.Error(), "not sent to 1 node(s): workload/n2: W") || !strings.Contains(err.Error(), warning) {
		t.Errorf("withheld from another node: %v", err)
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

// Peer groups at apply: bad ones are refused, a port opened to a group is taken as one
// opened to a container is, get names a group that nobody is in, and a caller that would
// push a container past its number of callers is refused, not the ones that are in.
func TestApplyPeerGroups(t *testing.T) {
	ctx := context.Background()
	s := &container.Service{Handlers: container.New()}
	apply := func(name string, ports, groups []string) error {
		_, err := s.Apply(ctx, &pbaccess.ResourceContainerActionApplyArgsDTO{
			Name: name, Node: "workload/node1", Image: "busybox:1.37", Network: "pod", PeerPorts: ports, PeerGroups: groups})
		return err
	}
	drift := func() string {
		resp, err := s.Get(ctx, &pbaccess.ResourceContainerActionGetArgsDTO{Name: "api"})
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(resp.Drift, "\n")
	}
	ports := make([]string, workload.MaxPeerPorts)
	for i := range ports {
		ports[i] = fmt.Sprintf("tcp:%d:group:workers", 1000+i)
	}
	if err := apply("api", ports, []string{"workers"}); err != nil {
		t.Fatal(err)
	}
	if d := drift(); d != `api peer_ports: no other container has "workers" in its peer_groups` {
		t.Errorf("drift = %q", d)
	}
	if err := apply("w", nil, []string{"Workers"}); err == nil {
		t.Error("a bad group name was accepted")
	}
	if err := apply("other", ports[:1], nil); err == nil || !strings.Contains(err.Error(), "already declared") {
		t.Errorf("a port the group's owner has: %v", err)
	}
	fit := workload.MaxPeerCallers / workload.MaxPeerPorts
	for i := range fit {
		if err := apply(fmt.Sprintf("w%d", i), nil, []string{"workers"}); err != nil {
			t.Fatalf("caller %d: %v", i, err)
		}
	}
	if d := drift(); d != "" {
		t.Errorf("drift = %q, want none", d)
	}
	if err := apply("more", nil, []string{"workers"}); err == nil || !strings.Contains(err.Error(), `peer_ports of container "api"`) {
		t.Errorf("one caller too many: %v", err)
	}
	if err := apply("more", nil, []string{"elsewhere"}); err != nil {
		t.Errorf("another group: %v", err)
	}
	if err := apply("w0", nil, []string{"workers"}); err != nil {
		t.Errorf("a caller that is in already: %v", err)
	}
	if err := apply("api", ports, []string{"workers"}); err != nil {
		t.Errorf("the owner again: %v", err)
	}
}

// On a node a peer port has one owner, wherever that runs. An apply must not bring a second
// one, by name or through a group: it would cut the callers of a container that has
// nothing to do with the applied one.
func TestApplyRefusesPortConflictAcrossNodes(t *testing.T) {
	ctx := context.Background()
	type decl struct {
		name, node    string
		ports, groups []string
	}
	web, workers := []string{"tcp:8080:group:web"}, []string{"tcp:8080:group:workers"}
	for _, c := range []struct {
		name  string
		have  []decl
		apply decl
		want  bool // refused
	}{
		{"join on the node of another owner", []decl{{"api1", "workload/n1", web, nil}, {"api2", "n2", workers, nil}}, decl{"w", "n1", nil, []string{"workers"}}, true},
		{"join on a node of its own", []decl{{"api1", "workload/n1", web, nil}, {"api2", "n2", workers, nil}}, decl{"w", "n3", nil, []string{"workers"}}, false},
		{"join on the owner's node", []decl{{"api1", "workload/n1", web, nil}, {"api2", "n2", workers, nil}}, decl{"w", "n2", nil, []string{"workers"}}, false},
		{"join the groups of two owners elsewhere", []decl{{"api1", "n1", web, nil}, {"api2", "n2", workers, nil}}, decl{"w", "n3", nil, []string{"web", "workers"}}, true},
		{"open to a group with a caller there", []decl{{"api1", "n1", web, nil}, {"w", "n1", nil, []string{"workers"}}}, decl{"api2", "n2", workers, nil}, true},
		{"second owner where a caller is let in from elsewhere", []decl{{"api2", "n2", workers, nil}, {"w", "n1", nil, []string{"workers"}}}, decl{"api1", "n1", web, nil}, true},
		{"another port", []decl{{"api1", "n1", []string{"tcp:81:group:web"}, nil}, {"api2", "n2", workers, nil}}, decl{"w", "n1", nil, []string{"workers"}}, false},
		{"a caller on every node connects inside each only", []decl{{"api1", "n1", web, nil}, {"api2", "n2", workers, nil}}, decl{"w", "workload/*", nil, []string{"workers"}}, false},
		{"by name: a caller comes to the node of another owner", []decl{{"api1", "n1", []string{"tcp:8080:x"}, nil}, {"api2", "n2", []string{"tcp:8080:w"}, nil}}, decl{"w", "n1", nil, nil}, true},
		{"by name: a caller comes to a node of its own", []decl{{"api1", "n1", []string{"tcp:8080:x"}, nil}, {"api2", "n2", []string{"tcp:8080:w"}, nil}}, decl{"w", "n3", nil, nil}, false},
		{"by name: api1 has callers elsewhere only, api2 lets a container of api1's node in", []decl{{"a", "n1", nil, nil}, {"y", "n3", nil, nil}, {"api1", "n1", []string{"tcp:8080:y"}, nil}}, decl{"api2", "n2", []string{"tcp:8080:a"}, nil}, true},
		{"by name: the same port for the callers of one's own node", []decl{{"a", "n1", nil, nil}, {"b", "n2", nil, nil}, {"api1", "n1", []string{"tcp:8080:a"}, nil}}, decl{"api2", "n2", []string{"tcp:8080:b"}, nil}, false},
		{"by name: two owners elsewhere", []decl{{"w", "n3", nil, nil}, {"api1", "n1", []string{"tcp:8080:w"}, nil}}, decl{"api2", "n2", []string{"tcp:8080:w"}, nil}, true},
		{"by name: another protocol", []decl{{"w", "n3", nil, nil}, {"api1", "n1", []string{"tcp:8080:w"}, nil}}, decl{"api2", "n2", []string{"udp:8080:w"}, nil}, false},
		{"by name: an owner opens one more port", []decl{{"a", "n1", nil, nil}, {"api1", "n1", []string{"tcp:8080:a"}, nil}, {"b", "n1", nil, nil}, {"api2", "n2", []string{"tcp:9090:b"}, nil}}, decl{"api2", "n2", []string{"tcp:9090:b", "tcp:8080:b"}, nil}, true},
		{"not the applied one's conflict", []decl{{"api1", "n1", web, nil}, {"api2", "n2", workers, nil}}, decl{"other", "n1", nil, []string{"else"}}, false},
	} {
		s := &container.Service{Handlers: container.New()}
		do := func(d decl) error {
			_, err := s.Apply(ctx, &pbaccess.ResourceContainerActionApplyArgsDTO{
				Name: d.name, Node: d.node, Image: "busybox:1.37", Network: "pod", PeerPorts: d.ports, PeerGroups: d.groups})
			return err
		}
		for _, d := range c.have {
			if err := do(d); err != nil {
				t.Fatalf("%s: %s: %v", c.name, d.name, err)
			}
		}
		if err := do(c.apply); (err != nil) != c.want || err != nil && !strings.Contains(err.Error(), "two owners") {
			t.Errorf("%s: %v, want refused=%v", c.name, err, c.want)
		}
	}
}

// Conflicts that are in the store already (from before they were refused, or from two
// applies at once) do not keep their containers from being changed.
func TestApplyAcceptsPortConflictItDoesNotBring(t *testing.T) {
	ctx := context.Background()
	h := container.New()
	s := &container.Service{Handlers: h}
	args := func(name, node, image string, ports ...string) *pbaccess.ResourceContainerActionApplyArgsDTO {
		return &pbaccess.ResourceContainerActionApplyArgsDTO{Name: name, Node: node, Image: image, Network: "pod", PeerPorts: ports}
	}
	for _, a := range []*pbaccess.ResourceContainerActionApplyArgsDTO{
		args("w", "n1", "img:1"), args("api1", "n1", "img:1", "tcp:8080:w"), args("api2", "n2", "img:1", "tcp:8080:w"), args("v", "n4", "img:1"),
	} {
		if _, err := h.Apply(ctx, a); err != nil { // past the checks
			t.Fatal(err)
		}
	}
	for _, a := range []*pbaccess.ResourceContainerActionApplyArgsDTO{
		args("w", "n1", "img:2"), args("api1", "n1", "img:2", "tcp:8080:w"), args("api2", "n2", "img:2", "tcp:8080:w"),
	} {
		if _, err := s.Apply(ctx, a); err != nil {
			t.Errorf("%s with another image: %v", a.Name, err)
		}
	}
	// It is the same one when an owner moves off the node and still lets w in, whichever
	// of the two moves.
	for _, a := range []*pbaccess.ResourceContainerActionApplyArgsDTO{
		args("api1", "n3", "img:2", "tcp:8080:w"), args("api1", "n1", "img:2", "tcp:8080:w"),
	} {
		if _, err := s.Apply(ctx, a); err != nil {
			t.Errorf("api1 to %s: %v", a.Node, err)
		}
	}
	// A conflict on another node is a new one.
	if _, err := s.Apply(ctx, args("api1", "n1", "img:2", "tcp:8080:w", "tcp:8080:v")); err != nil {
		t.Errorf("one owner on n4: %v", err)
	}
	if _, err := s.Apply(ctx, args("api2", "n2", "img:2", "tcp:8080:w", "tcp:8080:v")); err == nil || !strings.Contains(err.Error(), `two owners on node "n4"`) {
		t.Errorf("a second owner on n4: %v", err)
	}
}

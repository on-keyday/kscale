package workload

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
)

func podNamed(name string) Spec {
	s := nginx()
	s.Name, s.Network = name, NetworkPod
	return s
}

func hostsEngine(t *testing.T, f *fakeRuntime) (*Engine, string) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "pod_hosts")
	e := NewEngine(f, nil, WithVolumeRoot(t.TempDir()), WithHostsRoot(root))
	t.Cleanup(e.Close)
	return e, root
}

func (f *fakeRuntime) sandboxOf(t *testing.T, name string) *criapi.PodSandboxConfig {
	t.Helper()
	c := f.byName(name)
	if c == nil {
		t.Fatalf("no container %s", name)
	}
	return f.sandboxes[c.PodSandboxId].Config
}

func TestPodDNSAndHostnamePassedToCRI(t *testing.T) {
	f := newFake()
	e, _ := hostsEngine(t, f)
	declared, none, before, host := podNamed("declared"), podNamed("none"), podNamed("before"), nginx()
	declared.DNS = []string{"198.51.100.53", "198.51.100.54"}
	declared.Egress = []string{"udp:198.51.100.0/24:53"}
	none.Egress = []string{"tcp:203.0.113.0/24:443"}
	before.Egress = []string{"udp:198.51.100.53:53"} // from before the dns field
	host.Name = "onhost"
	if err := applySettled(context.Background(), e, []Spec{declared, none, before, host}); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]struct {
		dns      *criapi.DNSConfig
		hostname string
	}{
		"declared": {&criapi.DNSConfig{Servers: declared.DNS}, "declared"},
		"none":     {&criapi.DNSConfig{}, "none"},
		"before":   {nil, "before"},
		"onhost":   {nil, ""},
	} {
		c := f.sandboxOf(t, name)
		if !reflect.DeepEqual(c.DnsConfig, want.dns) || c.Hostname != want.hostname {
			t.Errorf("%s: dns %+v hostname %q, want %+v %q", name, c.DnsConfig, c.Hostname, want.dns, want.hostname)
		}
	}
}

// Changing dns recreates the container; not declaring it changes no hash.
func TestDNSHash(t *testing.T) {
	s := podNamed("web")
	if got, before := specHash(s), "d4fb9289436255ff3f1f821f360d1abd"; got != before {
		t.Errorf("a spec without dns hashes to %s, before the field existed to %s", got, before)
	}
	a, b := s, s
	a.DNS, b.DNS = []string{"198.51.100.53"}, []string{"198.51.100.54"}
	if specHash(a) == specHash(s) || specHash(a) == specHash(b) {
		t.Error("dns is not in the hash")
	}
}

func TestDNSValidate(t *testing.T) {
	for _, bad := range [][]string{{"resolver.example"}, {""}, {"2001:db8::53"}, {"198.51.100.53:53"}, {"127.0.0.53"}, {"169.254.1.2"}, {"0.0.0.0"},
		{"198.51.100.53", "198.51.100.53"}, {"198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4"}} {
		s := podNamed("web")
		s.DNS = bad
		if s.Validate() == nil {
			t.Errorf("dns %q accepted", bad)
		}
	}
	s := podNamed("web")
	s.DNS = []string{"198.51.100.53", "192.168.10.53", "169.254.1.1"}
	if err := s.Validate(); err != nil {
		t.Error(err)
	}
	s.Network = NetworkHost
	if err := s.Validate(); err == nil {
		t.Error("dns accepted on the host network")
	}
}

func TestCheckDNSReachable(t *testing.T) {
	for _, c := range []struct {
		server string
		egress []string
		ok     bool
	}{
		{"198.51.100.53", nil, false},
		{"198.51.100.53", []string{"udp:198.51.100.53:53"}, true},
		{"198.51.100.53", []string{"udp:0.0.0.0/0"}, true},
		{"198.51.100.53", []string{"dns:198.51.100.53"}, true},
		{"198.51.100.53", []string{"dns:198.51.100.54", "udp:*.example.com"}, false},
		{"198.51.100.53", []string{"tcp:198.51.100.53:53"}, false},
		{"198.51.100.53", []string{"udp:198.51.100.53:54", "udp:198.51.100.54:53"}, false},
		// A private range needs a rule as specific as it is.
		{"192.168.10.53", []string{"udp:0.0.0.0/0:53"}, false},
		{"192.168.10.53", []string{"udp:192.168.0.0/16:53"}, true},
		// Another pod of the node, at the pods' gateway.
		{"169.254.1.1", nil, true},
	} {
		s := podNamed("web")
		s.DNS, s.Egress = []string{c.server}, c.egress
		if err := s.CheckDNSReachable(); (err == nil) != c.ok {
			t.Errorf("%s with egress %q: %v", c.server, c.egress, err)
		}
	}
}

// A rollback runs the healthy declaration's dns with the current egress, even
// if that no longer opens it.
func TestRollbackTakesHealthyDNS(t *testing.T) {
	good, bad := podNamed("web"), podNamed("web")
	good.DNS, good.Egress = []string{"198.51.100.53"}, []string{"udp:198.51.100.53:53"}
	bad.DNS, bad.Egress = []string{"198.51.100.54"}, []string{"udp:198.51.100.54:53"}
	s, err := rollbackSpec(&good, bad)
	if err != nil || !slices.Equal(s.DNS, good.DNS) || !slices.Equal(s.Egress, bad.Egress) {
		t.Errorf("rolled back to dns %q egress %q (%v)", s.DNS, s.Egress, err)
	}
}

func TestPodHostname(t *testing.T) {
	label := regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	seen := map[string]string{}
	long := strings.Repeat("a", 63)
	for _, name := range []string{"web", long, long + "a", long + "b", "Web", "web.v1", "web-v1", "web/v1", "-web", "web-", "", "...", "名前",
		strings.Repeat("a", 53) + "--" + long} {
		h := podHostname(name)
		if !label.MatchString(h) {
			t.Errorf("%q: hostname %q is not a label", name, h)
		}
		if other, ok := seen[h]; ok {
			t.Errorf("%q and %q have the hostname %q", name, other, h)
		}
		seen[h] = name
	}
	for _, same := range []string{"web", "web-v1", "0", long} {
		if h := podHostname(same); h != same {
			t.Errorf("%q: hostname %q", same, h)
		}
	}
}

func hostsMountOf(f *fakeRuntime, name string) *criapi.Mount {
	for _, m := range f.mounts[f.byName(name).Id] {
		if m.ContainerPath == "/etc/hosts" {
			return m
		}
	}
	return nil
}

func TestPodHostsFile(t *testing.T) {
	f := newFake()
	e, root := hostsEngine(t, f)
	ctx := context.Background()
	web, ro, host := podNamed("web"), podNamed("ro/1"), nginx()
	ro.ReadonlyRootfs = true
	host.Name = "onhost"
	if err := applySettled(ctx, e, []Spec{web, ro, host}); err != nil {
		t.Fatal(err)
	}
	if m := hostsMountOf(f, "onhost"); m != nil {
		t.Errorf("a host network container mounts %+v", m)
	}
	if m := hostsMountOf(f, "ro/1"); m == nil || !m.Readonly {
		t.Errorf("with a read-only root filesystem: mount %+v", m)
	}
	m := hostsMountOf(f, "web")
	if m == nil || m.Readonly || filepath.Dir(m.HostPath) != root {
		t.Fatalf("mount %+v", m)
	}
	old, err := os.Stat(m.HostPath)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(m.HostPath)
	st, err := f.PodSandboxStatus(ctx, &criapi.PodSandboxStatusRequest{PodSandboxId: f.byName("web").PodSandboxId})
	if err != nil || st.Status.Network.Ip == "" {
		t.Fatalf("no pod IP: %+v %v", st, err)
	}
	ip := st.Status.Network.Ip
	if string(b) != "127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n"+ip+"\tweb\n" || old.Mode().Perm() != 0o644 {
		t.Errorf("hosts file (%v):\n%s", old.Mode(), b)
	}
	if fi, err := os.Stat(root); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("hosts root: %v %v", fi.Mode(), err)
	}

	// What the container wrote does not reach the next one, and the next one's
	// file is another: the running container keeps its own.
	if err := os.WriteFile(m.HostPath, []byte("changed"), 0o644); err != nil {
		t.Fatal(err)
	}
	mounted, err := os.Open(m.HostPath) // what the old container's mount holds
	if err != nil {
		t.Fatal(err)
	}
	defer mounted.Close()
	web.Env = []string{"A=b"}
	if err := applySettled(ctx, e, []Spec{web}); err != nil {
		t.Fatal(err)
	}
	if kept, err := io.ReadAll(mounted); err != nil || string(kept) != "changed" {
		t.Errorf("the file of the old container was written to: %q (%v)", kept, err)
	}
	if again, _ := os.ReadFile(m.HostPath); !strings.HasPrefix(string(again), "127.0.0.1\tlocalhost\n") {
		t.Errorf("recreated with:\n%s", again)
	}

	// An update that fails before the teardown leaves the file as it is: a
	// container that is created but not started mounts it only at its start.
	before, _ := os.ReadFile(m.HostPath)
	refused := web
	refused.SecretFiles = []string{"/key=missing"}
	if err := applySettled(ctx, e, []Spec{refused}); err == nil {
		t.Error("a secret file without its secret was accepted")
	}
	if after, _ := os.ReadFile(m.HostPath); string(after) != string(before) || !strings.Contains(string(after), "\tweb\n") || strings.Contains(string(after), "127.0.1.1") {
		t.Errorf("after a refused update:\n%s", after)
	}

	// Only web is still declared: the others' files are gone.
	left, _ := os.ReadDir(root)
	if len(left) != 1 || left[0].Name() != "web" {
		t.Errorf("left: %v", left)
	}
}

// A declared file at /etc/hosts wins, and an unusable directory stops the
// create without taking down what runs.
func TestPodHostsFileDeclaredOrFailed(t *testing.T) {
	f := newFake()
	e, root := hostsEngine(t, f)
	ctx := context.Background()
	s := podNamed("web")
	s.Volumes = []string{"etc:/etc/hosts"}
	if err := applySettled(ctx, e, []Spec{s}); err != nil {
		t.Fatal(err)
	}
	if m := f.mounts[f.byName("web").Id]; len(m) != 1 || strings.HasPrefix(m[0].HostPath, root) {
		t.Errorf("mounts %+v, want the declared one only", m)
	}
	s = podNamed("sec")
	s.SecretFiles = []string{"/etc/hosts=api"}
	s.Secrets = map[string]Secret{"api": {Value: "v", Tag: "t"}}
	if m, err := e.writeHostsFile(s, noPodIP); len(m) != 0 || err != nil {
		t.Errorf("mount %+v (%v) beside a secret file at /etc/hosts", m, err)
	}
	running := f.byName("web").Id
	if err := os.WriteFile(root, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := applySettled(ctx, e, []Spec{podNamed("web")}); err == nil || !strings.Contains(err.Error(), "hosts file") {
		t.Errorf("error %v", err)
	}
	if c := f.byName("web"); c == nil || c.Id != running {
		t.Error("the running container was taken down")
	}
}

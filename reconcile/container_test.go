package reconcile

import (
	"testing"

	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

type fakeSecrets map[string]string

func (f fakeSecrets) Lookup(name string) (string, string, bool) {
	v, ok := f[name]
	return v, "tag-" + name, ok
}
func (fakeSecrets) OnChange(func())    {}
func (fakeSecrets) Generation() uint64 { return 0 }

// A node's request carries the secrets its own containers reference, once each,
// and no other: a secret only a container on another node references stays off
// this node's wire. A reference to a missing secret is sent without a value.
func TestContainerRequestSendsOnlyThisNodesSecrets(t *testing.T) {
	desired := []*pbaccess.ResourceContainerActionGetResponseDTO{
		{Name: "a1", Node: "workload/a", SecretEnv: []string{"K=shared", "L=only-a"}},
		{Name: "a2", Node: "workload/a", SecretEnv: []string{"K=shared", "M=missing"}},
		{Name: "a3", Node: "workload/a"},
		{Name: "b1", Node: "workload/b", SecretEnv: []string{"K=only-b"}},
	}
	secrets := fakeSecrets{"shared": "v-shared", "only-a": "v-a", "only-b": "v-b", "unused": "v-unused"}
	onA := func(i *pbaccess.ResourceContainerActionGetResponseDTO) bool { return i.Node == "workload/a" }

	req := containerRequest(desired, onA, secrets)
	if len(req.Containers) != 3 {
		t.Fatalf("containers = %d, want 3", len(req.Containers))
	}
	if got := req.Containers[1].SecretEnv; len(got) != 2 || got[1] != "M=missing" {
		t.Fatalf("secret_env not passed through: %v", got)
	}
	got := map[string]string{}
	for _, s := range req.Secrets {
		if _, dup := got[s.Name]; dup {
			t.Fatalf("secret %q sent twice", s.Name)
		}
		got[s.Name] = s.Value
		if s.Tag != "tag-"+s.Name {
			t.Fatalf("secret %q tag = %q", s.Name, s.Tag)
		}
	}
	if len(got) != 2 || got["shared"] != "v-shared" || got["only-a"] != "v-a" {
		t.Fatalf("node a got secrets %v, want shared and only-a", got)
	}

	none := containerRequest(desired, func(*pbaccess.ResourceContainerActionGetResponseDTO) bool { return false }, secrets)
	if len(none.Containers) != 0 || len(none.Secrets) != 0 {
		t.Fatalf("node with no containers got %v", none)
	}
}

func TestContainersUsingSecret(t *testing.T) {
	desired := []*pbaccess.ResourceContainerActionGetResponseDTO{
		{Name: "b", SecretEnv: []string{"K=api"}},
		{Name: "a", SecretEnv: []string{"X=db", "Y=api"}},
		{Name: "c", SecretEnv: []string{"K=apix"}},
		{Name: "d"},
	}
	if got := ContainersUsingSecret(desired, "api"); len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("users of api = %v", got)
	}
	if got := ContainersUsingSecret(desired, "none"); len(got) != 0 {
		t.Fatalf("users of none = %v", got)
	}
}

package imagepolicy_test

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/service/imagepolicy"
)

const (
	digestA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	digestB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func apply(s *imagepolicy.Service, name string, allow ...string) (*pbaccess.ResourceImagePolicyActionApplyResponseDTO, error) {
	return s.Apply(context.Background(), &pbaccess.ResourceImagePolicyActionApplyArgsDTO{Name: name, Allow: allow})
}

func stored(t *testing.T, s *imagepolicy.Service) []*pbaccess.ResourceImagePolicyActionGetResponseDTO {
	t.Helper()
	got, err := s.List(context.Background(), &pbaccess.ResourceImagePolicyActionListArgsDTO{})
	if err != nil {
		t.Fatal(err)
	}
	return got.Items
}

func TestCheck(t *testing.T) {
	for _, c := range []struct {
		rule    string
		allowed []string
		refused []string
	}{
		{"registry.example/team/app",
			[]string{"registry.example/team/app", "registry.example/team/app:1", "registry.example/team/app@" + digestA, "registry.example/team/app:1@" + digestA},
			[]string{"registry.example/team/app2", "registry.example/team/app/sub", "registry.example/team", "team/app", "registry.example.evil.example/team/app",
				"registry.example:5000/team/app", "evil.example/registry.example/team/app", "REGISTRY.example/team/app"}},
		{"registry.example/team/*",
			[]string{"registry.example/team/app:1", "registry.example/team/a/b"},
			[]string{"registry.example/team", "registry.example/teammate/app", "registry.example/other/app", "registry.example/team/../other/app"}},
		{"registry.example:5000/*",
			[]string{"registry.example:5000/app", "registry.example:5000/a/b:1"},
			[]string{"registry.example/app", "registry.example:5001/app"}},
		{"registry.example/app@" + digestA,
			[]string{"registry.example/app@" + digestA, "registry.example/app:1@" + digestA},
			[]string{"registry.example/app", "registry.example/app:1", "registry.example/app@" + digestB, "registry.example/other@" + digestA}},
		// The short names of Docker Hub are read as containerd reads them.
		{"docker.io/library/*",
			[]string{"nginx", "nginx:1", "library/nginx", "docker.io/nginx", "index.docker.io/library/nginx", "docker.io/library/cafe"},
			[]string{"someone/nginx", "docker.io/someone/nginx", "registry.example/library/nginx",
				// Not names only: containerd would also look for an image with such an ID.
				"cafe", "sha256:cafe", digestA, strings.TrimPrefix(digestA, "sha256:"),
				"", " nginx", "nginx ", "NGINX", "nginx:", "nginx@sha256:cafe", "docker://nginx"}},
	} {
		s := &imagepolicy.Service{Handlers: imagepolicy.New()}
		if _, err := apply(s, "p", c.rule); err != nil {
			t.Fatalf("%s: %v", c.rule, err)
		}
		for _, image := range c.allowed {
			if err := s.Check(image); err != nil {
				t.Errorf("%s: %v", c.rule, err)
			}
		}
		for _, image := range c.refused {
			if s.Check(image) == nil {
				t.Errorf("%s: %q allowed", c.rule, image)
			}
		}
	}
}

// Any rule of any policy allows; without a policy every image is allowed, also one that
// no policy could judge.
func TestCheckPolicies(t *testing.T) {
	s := &imagepolicy.Service{Handlers: imagepolicy.New()}
	for _, image := range []string{"nginx", "cafe", ""} {
		if err := s.Check(image); err != nil {
			t.Errorf("without a policy: %v", err)
		}
	}
	for name, rules := range map[string][]string{"a": {"registry.example/a", "registry.example/b"}, "b": {"registry.example/c"}} {
		if _, err := apply(s, name, rules...); err != nil {
			t.Fatal(err)
		}
	}
	for _, image := range []string{"registry.example/a", "registry.example/b", "registry.example/c"} {
		if err := s.Check(image); err != nil {
			t.Error(err)
		}
	}
	for i, name := range []string{"a", "b"} {
		if s.Check("registry.example/d") == nil {
			t.Error("allowed by no policy, and accepted")
		}
		// Only the delete of the last one says that every image is allowed now.
		resp, err := s.Delete(context.Background(), &pbaccess.ResourceImagePolicyActionDeleteArgsDTO{Name: name})
		if err != nil || resp.Name != name || strings.Contains(resp.Note, "every image") != (i == 1) {
			t.Fatalf("delete %s: %+v, %v", name, resp, err)
		}
	}
	if err := s.Check("registry.example/d"); err != nil {
		t.Errorf("after the last policy was deleted: %v", err)
	}
}

func TestApplyRefusesRules(t *testing.T) {
	s := &imagepolicy.Service{Handlers: imagepolicy.New()}
	for rule, want := range map[string]string{
		"":                              "invalid reference",
		"*":                             "last part",
		"/*":                            "want a registry",
		"*/app":                         "last part",
		"registry.example/te*":          "last part",
		"registry.example/*/app":        "last part",
		"registry.example/*/*":          "want a registry",
		"registry.example//*":           "want a registry",
		"team/*":                        "want a registry",
		"index.docker.io/*":             "want a registry",
		"registry.example/app:1/*":      "want a registry",
		"nginx":                         "docker.io/library/nginx",
		"team/app":                      "docker.io/team/app",
		"index.docker.io/team/app":      "docker.io/team/app",
		"registry.example/app:1":        "a tag cannot be allowed",
		"registry.example/app@sha256:a": "invalid",
	} {
		if _, err := apply(s, "p", "registry.example/good", rule); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want an error with %q", rule, err, want)
		}
	}
	if _, err := apply(s, "p"); err == nil {
		t.Error("a policy that allows nothing was accepted")
	}
	if _, err := apply(s, "", "registry.example/good"); err == nil {
		t.Error("a policy without a name was accepted")
	}
	if n := len(stored(t, s)); n != 0 {
		t.Fatalf("%d refused policies stored", n)
	}
}

// Apply names the declared containers that are not allowed now, and does not store that.
func TestApplyReportsOutside(t *testing.T) {
	s := &imagepolicy.Service{Handlers: imagepolicy.New(), Containers: func() []*pbaccess.ResourceContainerActionGetResponseDTO {
		return []*pbaccess.ResourceContainerActionGetResponseDTO{
			{Name: "z", Image: "someone/app"}, {Name: "ok", Image: "registry.example/app:1"}, {Name: "b", Image: "cafe"},
		}
	}}
	resp, err := apply(s, "p", "registry.example/*")
	if err != nil || !slices.Equal(resp.Outside, []string{"b", "z"}) {
		t.Fatalf("outside = %v, %v", resp, err)
	}
	if d := stored(t, s); len(d) != 1 || len(d[0].Outside) != 0 {
		t.Fatalf("stored: %+v", d)
	}
	if resp, err = apply(s, "q", "docker.io/someone/app"); err != nil || !slices.Equal(resp.Outside, []string{"b"}) {
		t.Fatalf("outside = %v, %v", resp, err)
	}
}

// A policy survives a restart, and one with a rule this version cannot read still limits.
func TestRestore(t *testing.T) {
	s := &imagepolicy.Service{Handlers: imagepolicy.New()}
	if _, err := apply(s, "p", "registry.example/*"); err != nil {
		t.Fatal(err)
	}
	raw, err := s.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	r := imagepolicy.New()
	if err := r.Restore(raw); err != nil {
		t.Fatal(err)
	}
	if r.Check("registry.example/app") != nil || r.Check("someone/app") == nil {
		t.Error("the restored policy decides otherwise")
	}
	if err := r.Restore(json.RawMessage(`{"p":{"name":"p","allow":["signed-by:someone"]}}`)); err != nil {
		t.Fatal(err)
	}
	if r.Check("registry.example/app") == nil {
		t.Error("a rule that cannot be read allowed an image")
	}
}

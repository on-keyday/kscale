package container_test

import (
	"context"
	"slices"
	"strings"
	"testing"

	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/service/container"
	"github.com/on-keyday/kscale/service/imagepolicy"
)

// An image that no image_policy allows is refused, stored nowhere and pushed to no node.
// What was declared before the policy stays as it was, and get and diff say so.
func TestApplyImagePolicy(t *testing.T) {
	ctx := context.Background()
	policies := &imagepolicy.Service{Handlers: imagepolicy.New()}
	s := &container.Service{Handlers: container.New(), CheckImage: policies.Check}
	pushes := 0
	s.OnChange(func() { pushes++ })
	apply := func(name, image string, env ...string) error {
		_, err := s.Apply(ctx, &pbaccess.ResourceContainerActionApplyArgsDTO{Name: name, Node: "*", Image: image, Env: env})
		return err
	}
	drift := func(name string) []string {
		t.Helper()
		got, err := s.Get(ctx, &pbaccess.ResourceContainerActionGetArgsDTO{Name: name})
		if err != nil {
			t.Fatal(err)
		}
		return got.Drift
	}
	diff := func() []string {
		t.Helper()
		got, err := s.Diff(ctx, &pbaccess.ResourceContainerActionDiffArgsDTO{})
		if err != nil {
			t.Fatal(err)
		}
		return got.Entries
	}

	for name, image := range map[string]string{"old": "someone/app:1", "web": "registry.example/web:1"} {
		if err := apply(name, image); err != nil {
			t.Fatalf("without a policy: %v", err)
		}
	}
	if d := diff(); len(d) != 0 {
		t.Fatalf("diff without a policy: %q", d)
	}
	if _, err := policies.Apply(ctx, &pbaccess.ResourceImagePolicyActionApplyArgsDTO{Name: "p", Allow: []string{"registry.example/*"}}); err != nil {
		t.Fatal(err)
	}

	before := pushes
	for _, c := range [][2]string{{"new", "someone/app:1"}, {"web", "registry.exampIe/web:1"}, {"web", "web:1"}} {
		if err := apply(c[0], c[1]); err == nil || !strings.Contains(err.Error(), "image_polic") && !strings.Contains(err.Error(), "image policies") {
			t.Errorf("%s: %v, want refused by the policy", c[1], err)
		}
	}
	// The image declared already is refused too: the changed env would make a new container of it.
	if err := apply("old", "someone/app:1", "K=v"); err == nil {
		t.Error("a change to a container outside the policy was accepted")
	}
	if pushes != before || len(s.Desired()) != 2 {
		t.Fatalf("a refused apply was stored or pushed: %d pushes, %+v", pushes-before, s.Desired())
	}

	want := []string{"old image_policy: image docker.io/someone/app:1 is not allowed by any image_policy; it stays as declared, but its next apply is refused"}
	if d := diff(); !slices.Equal(d, want) {
		t.Errorf("diff = %q", d)
	}
	if d := drift("old"); !slices.Equal(d, want) {
		t.Errorf("get old: drift = %q", d)
	}
	if d := drift("web"); len(d) != 0 {
		t.Errorf("get web: drift = %q", d)
	}
	if err := apply("web", "registry.example/web:2"); err != nil {
		t.Errorf("an allowed image: %v", err)
	}
}

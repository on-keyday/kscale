package workload

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
)

// An image declared by digest is valid, and is what the runtime is told to look
// for, to pull and to make the container from. List says what the runtime made it
// from, and nothing while the image is still being pulled.
func TestImageByDigest(t *testing.T) {
	digest := "registry.example/web@sha256:" + strings.Repeat("a", 64)
	f := newFake()
	f.imageID, f.imageDigest = "sha256:1d", digest
	f.pullGate = make(chan struct{})
	e := NewEngine(f, nil)
	defer e.Close()
	ctx := context.Background()
	spec := Spec{Name: "web", Image: digest, Restart: "always"}
	if err := spec.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := e.Apply(ctx, []Spec{spec}); err != nil {
		t.Fatal(err)
	}
	list, err := e.List(ctx)
	if err != nil || len(list) != 1 || list[0].Pull.State != PullStatePulling || list[0].ImageDigest != "" || list[0].ImageID != "" {
		t.Fatalf("while pulling: %+v, %v", list, err)
	}
	close(f.pullGate)
	<-e.Wake()
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.pulled, []string{digest}) {
		t.Fatalf("pulled %v", f.pulled)
	}
	if got := f.byName("web").Image.Image; got != digest {
		t.Fatalf("the container was created from %q", got)
	}
	list, err = e.List(ctx)
	if err != nil || len(list) != 1 || list[0].ImageDigest != digest || list[0].ImageID != "sha256:1d" {
		t.Fatalf("List = %+v, %v", list, err)
	}
	f.statusErr = errors.New("no answer") // the ID and a declared digest are known without the status
	list, err = e.List(ctx)
	if err != nil || len(list) != 1 || list[0].ImageDigest != digest || list[0].ImageID != "sha256:1d" {
		t.Fatalf("without a status: %+v, %v", list, err)
	}
}

func TestImageOf(t *testing.T) {
	const id, digest = "sha256:1d", "r/web@sha256:aa"
	for _, c := range []struct {
		name       string
		ctr        criapi.Container
		status     *criapi.ContainerStatus
		digest, id string
	}{
		{"containerd", criapi.Container{ImageRef: id}, &criapi.ContainerStatus{ImageRef: digest}, digest, id},
		{"containerd, the image is gone", criapi.Container{ImageRef: id}, &criapi.ContainerStatus{ImageRef: id}, "", id},
		{"no status", criapi.Container{ImageRef: id}, nil, "", id},
		{"a runtime that fills image_id", criapi.Container{ImageRef: digest, ImageId: id}, &criapi.ContainerStatus{ImageRef: digest, ImageId: id}, digest, id},
		{"declared by digest, also pulled under another", criapi.Container{Image: &criapi.ImageSpec{Image: digest}, ImageRef: id},
			&criapi.ContainerStatus{ImageRef: "r/web@sha256:bb"}, digest, id},
		{"nothing", criapi.Container{}, &criapi.ContainerStatus{}, "", ""},
	} {
		if d, i := imageOf(&c.ctr, c.status); d != c.digest || i != c.id {
			t.Errorf("%s: %q, %q", c.name, d, i)
		}
	}
}

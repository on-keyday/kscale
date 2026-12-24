package container

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/reconcile"
)

// ran is a node that is to run web from r/web:1 and runs it from image, of which
// it reports digest and id.
func ran(node, image, digest, id string) nodeState {
	return nodeState{node: node,
		desired: map[string]*pbaccess.ResourceContainerActionGetResponseDTO{"web": {Name: "web", Image: "r/web:1"}},
		reported: []*pb.WorkloadServiceContainerStatus{
			{Name: "web", ContainerId: "c", Image: image, State: "RUNNING", ImageDigest: digest, ImageId: id}},
		known: reconcile.AllContainerSpecFields(),
	}
}

func TestDiffShowsImagesThatDiffer(t *testing.T) {
	const tag = "r/web:1"
	failed := ran("n3", tag, "r/web@sha256:b", "sha256:2")
	failed.reported, failed.err = nil, errors.New("E")
	pulling := ran("n3", tag, "", "")
	pulling.reported[0].ContainerId, pulling.reported[0].State = "", ""
	pulling.reported[0].PullState, pulling.reported[0].PullImage = "PULLING", tag
	on := func(arch string, st nodeState) nodeState { st.arch = arch; return st }
	a, b := ran("n1", tag, "r/web@sha256:a", "sha256:1"), ran("n2", tag, "r/web@sha256:b", "sha256:2")
	for _, c := range []struct {
		name   string
		states []nodeState
		want   []string
	}{
		{"the tag led to two images", []nodeState{a, b, ran("n0", tag, "r/web@sha256:a", "sha256:1")},
			[]string{"web: image r/web:1 is not the same on all nodes: r/web@sha256:a on n0, n1; r/web@sha256:b on n2"}},
		{"two platforms of one image", []nodeState{a, ran("n2", tag, "r/web@sha256:a", "sha256:2")}, nil},
		{"one digest from two repositories", []nodeState{a, ran("n2", tag, "mirror/web@sha256:a", "sha256:2")}, nil},
		{"a new index with the same image for this platform", []nodeState{a, ran("n2", tag, "r/web@sha256:b", "sha256:1")}, nil},
		{"n3 connects the two", []nodeState{a, b, ran("n3", tag, "r/web@sha256:b", "sha256:1")}, nil},
		{"an index that changed for one platform, run by one node of it", []nodeState{on("amd64", a),
			on("amd64", ran("n2", tag, "r/web@sha256:b", "sha256:1")), on("arm64", ran("n3", tag, "r/web@sha256:b", "sha256:3"))}, nil},
		{"an index that changed for one platform, whose nodes differ", []nodeState{on("amd64", a),
			on("amd64", ran("n2", tag, "r/web@sha256:b", "sha256:1")),
			on("arm64", ran("n3", tag, "r/web@sha256:a", "sha256:3")), on("arm64", ran("n4", tag, "r/web@sha256:b", "sha256:4"))},
			[]string{"web: image r/web:1 is not the same on all nodes: r/web@sha256:a on n1, n3; r/web@sha256:b on n2, n4"}},
		{"only the ID is known", []nodeState{a, ran("n2", tag, "", "sha256:2"), ran("n3", tag, "", "sha256:1")},
			[]string{"web: image r/web:1 is not the same on all nodes: image ID sha256:2 on n2; r/web@sha256:a on n1, n3"}},
		{"an agent that predates the fields", []nodeState{a, ran("n2", tag, "", "")}, nil},
		{"another image than the declared one", []nodeState{a, ran("n2", "r/web:0", "r/web@sha256:b", "sha256:2")},
			[]string{"n2 web: image desired=r/web:1 actual=r/web:0"}},
		{"no answer, no container", []nodeState{a, failed}, []string{"n3: ERROR E"}},
		{"still pulling", []nodeState{a, pulling}, []string{"n3 web: +missing (desired, not present; pulling r/web:1)"}},
	} {
		if got := diffLines(c.states); !slices.Equal(got, c.want) {
			t.Errorf("%s:\n%s\nwant:\n%s", c.name, strings.Join(got, "\n"), strings.Join(c.want, "\n"))
		}
	}
}

func TestImageLines(t *testing.T) {
	failed := ran("n5", "", "", "")
	failed.err = errors.New("E")
	elsewhere := ran("n6", "r/web:1", "r/web@sha256:a", "sha256:1")
	elsewhere.desired = nil
	got := imageLines("web", []nodeState{
		ran("n1", "r/web:1", "r/web@sha256:a", "sha256:1"), ran("n2", "r/web:0", "r/web@sha256:b", "sha256:2"),
		ran("n3", "r/web:1", "", "sha256:1"), ran("n4", "r/web:1", "", ""), failed, elsewhere,
	})
	want := []string{
		"n1: r/web@sha256:a", "n2: r/web@sha256:b (from r/web:0, not the declared image)",
		"n3: image ID sha256:1", "n4: unknown (not reported by the node)", "n5: ERROR E",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// The nodes connect in any order, and a node that reconnects comes back as another
// entry of the list the answer is built from. So the images of one unchanged fleet must
// not depend on that order: a monitor, cli --dump and a script compare each answer of
// get and list with the one before, and lines that only moved read as a change.
func TestImageLinesOrderIsByNodeName(t *testing.T) {
	unasked := ran("n3", "", "", "")
	unasked.err = errors.New("E")
	states := []nodeState{
		ran("n2", "r/web:1", "r/web@sha256:b", "sha256:2"), unasked,
		ran("n1", "r/web:1", "r/web@sha256:a", "sha256:1"),
	}
	reconnected := slices.Clone(states)
	slices.Reverse(reconnected)
	want := []string{"n1: r/web@sha256:a", "n2: r/web@sha256:b", "n3: ERROR E"}
	for _, order := range [][]nodeState{states, reconnected} {
		if got := imageLines("web", order); !slices.Equal(got, want) {
			t.Fatalf("asked in the order %v:\ngot:\n%s\nwant:\n%s", nodeNames(order), strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	}
}

func nodeNames(states []nodeState) []string {
	out := make([]string, len(states))
	for i, st := range states {
		out[i] = st.node
	}
	return out
}

// An image declared by digest is stored and sent to the nodes as it is.
func TestApplyImageByDigest(t *testing.T) {
	digest := "registry.example/web@sha256:" + strings.Repeat("a", 64)
	s := &Service{Handlers: New()}
	if _, err := s.Apply(context.Background(), &pbaccess.ResourceContainerActionApplyArgsDTO{Name: "web", Node: "workload/n1", Image: digest}); err != nil {
		t.Fatal(err)
	}
	if got := reconcile.ContainerSpecOf(s.Desired()[0], nil).Image; got != digest {
		t.Fatalf("the nodes are sent %q", got)
	}
	list, err := s.List(context.Background(), &pbaccess.ResourceContainerActionListArgsDTO{})
	if err != nil || len(list.Items) != 1 || list.Items[0].Image != digest {
		t.Fatalf("List = %+v, %v", list, err)
	}
}

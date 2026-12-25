package container_test

import (
	"context"
	"slices"
	"strings"
	"testing"

	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/service/container"
)

// Get shows for every container that no node matches it now; Diff, on which nodewatch
// alerts, only for those that name a node.
func TestUnplacedContainers(t *testing.T) {
	ctx := context.Background()
	nodes := map[string]string{}
	s := &container.Service{Handlers: container.New(), Nodes: func() map[string]string { return nodes }}
	for name, node := range map[string]string{"one": "workload/w1", "all": "workload/*", "any": "*"} {
		if _, err := s.Apply(ctx, &pbaccess.ResourceContainerActionApplyArgsDTO{Name: name, Node: node, Image: "x"}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(what string, wantDiff []string, wantGet bool) {
		t.Helper()
		diff, err := s.Diff(ctx, &pbaccess.ResourceContainerActionDiffArgsDTO{})
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, e := range diff.Entries {
			name, _, _ := strings.Cut(e, " node: ")
			names = append(names, name)
		}
		if !slices.Equal(names, wantDiff) {
			t.Errorf("%s: diff %q", what, diff.Entries)
		}
		for _, name := range []string{"one", "all", "any"} {
			got, err := s.Get(ctx, &pbaccess.ResourceContainerActionGetArgsDTO{Name: name})
			if err != nil || (len(got.Drift) == 1) != wantGet {
				t.Errorf("%s: get %s: %+v, %v", what, name, got, err)
			}
		}
	}
	check("no workload node", []string{"one"}, true)
	nodes["w1.workload.dp.system.example"] = "workload"
	check("declared", nil, false)
}

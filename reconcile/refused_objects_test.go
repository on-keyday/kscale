package reconcile

import (
	"slices"
	"testing"

	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
)

func TestWithRefusedObjects(t *testing.T) {
	batch := &pbstat.StatBatch{Stats: []*pbstat.Stats{{}, {DpObject: &pbstat.DpObjectStat{
		RefusedObjects: &pbstat.StringList{Items: []string{"balancer: lb.o: size mismatch"}}}}}}
	refused := "l4lb_object: refused by the agent: balancer: lb.o: size mismatch"
	for _, c := range []struct {
		name  string
		errs  []string
		batch *pbstat.StatBatch
		want  []string
	}{
		{"no stats", []string{"mtu: x"}, nil, []string{"mtu: x"}},
		{"nothing refused", nil, &pbstat.StatBatch{Stats: []*pbstat.Stats{{}}}, nil},
		{"added", []string{"mtu: x"}, batch, []string{"mtu: x", refused}},
		{"the push failed already", []string{"l4lb_object: y"}, batch, []string{"l4lb_object: y"}},
	} {
		if got := WithRefusedObjects(c.errs, c.batch); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

package stats

import (
	"reflect"
	"testing"

	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
)

func TestCacheContainerRuntime(t *testing.T) {
	c := NewCache()
	rt := &pbstat.ContainerRuntimeStat{RuntimeName: "containerd", RuntimeVersion: "2.1.0"}
	c.Set("old", &pbstat.StatBatch{Stats: []*pbstat.Stats{stamped("c1", &pbstat.Stats{CommonName: "old"})}})
	c.Set("n1", &pbstat.StatBatch{Stats: []*pbstat.Stats{nil, stamped("c1", &pbstat.Stats{}), stamped("c1", &pbstat.Stats{ContainerRuntime: rt})}})
	for _, tc := range []struct {
		node, conn string
		want       *pbstat.ContainerRuntimeStat
	}{{"n1", "c1", rt}, {"n1", "c2", nil}, {"old", "c1", nil}, {"none", "c1", nil}} {
		if got := c.ContainerRuntime(tc.node, tc.conn); got != tc.want {
			t.Errorf("%s over %s: %+v", tc.node, tc.conn, got)
		}
	}
}

// Stats.container_runtime (field 21) between an agent and a control plane of which one
// predates it: what the older one knows is read, and the field is skipped or absent.
func TestContainerRuntimeWire(t *testing.T) {
	in := &pbstat.Stats{CommonName: "n1", DpType: "workload", ContainerRuntime: &pbstat.ContainerRuntimeStat{
		RuntimeName: "containerd", RuntimeVersion: "2.1.0", RuntimeNotReady: []string{"NetworkReady: x"}, RuntimeError: "e",
		OciRuntimes: []*pbstat.OciRuntimeStat{{OciHandler: "runc", OciName: "runc", OciVersion: "1.3.3"}, {OciHandler: "b", OciError: "e"}},
	}}
	wire, err := in.Append(nil)
	if err != nil {
		t.Fatal(err)
	}
	var out pbstat.Stats
	if err := out.Decode(wire); err != nil || !reflect.DeepEqual(&out, in) {
		t.Fatalf("round trip: %+v, %v", out, err)
	}

	// A new agent, an old control plane: BuildStat has fields 1 to 4 only, and stands in
	// for a Stats without field 21.
	var older pbstat.BuildStat
	if err := older.Decode(wire); err != nil || older != (pbstat.BuildStat{}) {
		t.Fatalf("a field that the reader does not know is not skipped: %+v, %v", older, err)
	}

	// An old agent, a new control plane.
	wire, err = (&pbstat.Stats{CommonName: "n1", DpType: "workload"}).Append(nil)
	if err != nil {
		t.Fatal(err)
	}
	out = pbstat.Stats{}
	if err := out.Decode(wire); err != nil || out.CommonName != "n1" || out.ContainerRuntime != nil {
		t.Fatalf("without the field: %+v, %v", out, err)
	}
}

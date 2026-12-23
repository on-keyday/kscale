package stats

import (
	"testing"

	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
)

func TestCacheHostSpec(t *testing.T) {
	c := NewCache()
	if got := c.HostSpec("n"); got != nil {
		t.Fatalf("no batch: %+v", got)
	}
	c.Set("n", &pbstat.StatBatch{Stats: []*pbstat.Stats{{CommonName: "n"}}}) // an older agent
	if got := c.HostSpec("n"); got != nil {
		t.Fatalf("no spec: %+v", got)
	}
	c.Set("n", &pbstat.StatBatch{Stats: []*pbstat.Stats{nil, {}, {HostSpec: &pbstat.HostSpecStat{CpuCount: 4}}}})
	if got := c.HostSpec("n"); got == nil || got.CpuCount != 4 {
		t.Fatalf("got %+v", got)
	}
	c.Delete("n")
	if got := c.HostSpec("n"); got != nil {
		t.Fatalf("after the node left: %+v", got)
	}
}

package stats

import (
	"bytes"
	"testing"

	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
)

func stamped(connID string, st *pbstat.Stats) *pbstat.Stats {
	st.Connection = &pbstat.ConnectionStat{ConnId: connID}
	return st
}

// TestCacheBuild: the build comes from whichever Stats entry of the latest batch
// carries it, on the node's current connection; a node whose batch has none (an
// older agent), that has not reported yet, or whose cached batch is from an older
// connection yields nil (unknown).
func TestCacheBuild(t *testing.T) {
	c := NewCache()
	if b := c.Build("n1", "c1"); b != nil {
		t.Fatalf("no batch: got %+v", b)
	}
	c.Set("old", &pbstat.StatBatch{Stats: []*pbstat.Stats{stamped("c0", &pbstat.Stats{CommonName: "old"})}})
	if b := c.Build("old", "c0"); b != nil {
		t.Fatalf("agent without the field: got %+v", b)
	}
	c.Set("n1", &pbstat.StatBatch{Stats: []*pbstat.Stats{
		nil,
		stamped("c1", &pbstat.Stats{CommonName: "n1", Build: &pbstat.BuildStat{Revision: "abc", Modified: true}}),
		stamped("c1", &pbstat.Stats{Popcache: &pbstat.PopcacheStat{}}),
	}})
	if b := c.Build("n1", "c1"); b == nil || b.Revision != "abc" || !b.Modified {
		t.Fatalf("got %+v", b)
	}
	// The agent restarted on a new binary: connection c2 took over, but its first
	// batch has not arrived, so the cache still holds c1's. The old build must
	// not be shown for c2.
	if b := c.Build("n1", "c2"); b != nil {
		t.Fatalf("stale build from an older connection: %+v", b)
	}
	c.Delete("n1")
	if b := c.Build("n1", "c1"); b != nil {
		t.Fatalf("after delete: got %+v", b)
	}
}

// TestStatsBuildWireRoundTrip: Stats.build (field 18) survives the generated
// encoder/decoder, so what an agent sends is what the CP caches.
func TestStatsBuildWireRoundTrip(t *testing.T) {
	in := &pbstat.Stats{CommonName: "n1", Build: &pbstat.BuildStat{Revision: "abc", VcsTime: "2026-12-01T00:00:00Z", Modified: true, GoVersion: "go1.25.0"}}
	var buf bytes.Buffer
	if err := in.Encode(&buf); err != nil {
		t.Fatal(err)
	}
	out := &pbstat.Stats{}
	if err := out.Decode(buf.Bytes()); err != nil {
		t.Fatal(err)
	}
	if out.Build == nil || *out.Build != *in.Build {
		t.Fatalf("round trip: got %+v, want %+v", out.Build, in.Build)
	}
}

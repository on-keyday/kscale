package nodewatch

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"strings"
	"testing"

	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
	"github.com/on-keyday/kscale/protobuf/wire"
)

// An l4lb's packed counters are longer than one tool result may be. What the model is given
// must still name the node and hold its BGP session, and every number as it was.
func TestReadableStats(t *testing.T) {
	long := bytes.Repeat([]byte{1, 2, 3}, 4000)
	raw, err := json.MarshalIndent(&pbstat.StatBatch{Stats: []*pbstat.Stats{{
		CommonName: "node1.l4lb.example",
		L4Lb: &pbstat.L4LbStat{PacketSizes: long, SrcIps: long, PortFilterDropTotal: math.MaxUint64,
			PathProbes: []*pbstat.PathProbeStat{{Dest: "192.0.2.1", Loss: 0.25}}},
		HostRealtime: &pbstat.HostRealtimeStat{LoadAvg: []float64{1.5}},
		Bgp:          &pbstat.BgpStat{BgpSession: "Established"},
	}, {CommonName: "node2.dns.example"}}}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(truncate(string(raw), 16000), "node1.l4lb") {
		t.Fatal("the raw answer shows the node's name before the cut: this test shows nothing")
	}
	got := readableStats(string(raw))
	if len(got) > 1500 {
		t.Errorf("%d bytes:\n%.2000s", len(got), got)
	}
	for _, want := range []string{"node1.l4lb.example", "node2.dns.example", "Established", "18446744073709551615",
		`"dest": "192.0.2.1"`, "0.25", "1.5", `"packet_sizes": "(binary, 16000 base64 characters, not shown)"`} {
		if !strings.Contains(got, want) {
			t.Errorf("%s is missing in:\n%.2000s", want, got)
		}
	}
	for _, other := range []string{"", "not JSON", "{}"} {
		if got := readableStats(other); got != other {
			t.Errorf("readableStats(%q) = %q", other, got)
		}
	}
}

// cannedStream answers a call with one message.
type cannedStream []byte

func (c cannedStream) ReadMessage(context.Context) ([]byte, error) { return c, nil }
func (cannedStream) SendMessage(context.Context, []byte) error     { return nil }
func (cannedStream) Close() error                                  { return nil }

// The tool the model calls gives the readable form.
func TestStatsGetToolIsReadable(t *testing.T) {
	answer, err := (&pbstat.StatBatch{Stats: []*pbstat.Stats{{CommonName: "node1.l4lb.example",
		L4Lb: &pbstat.L4LbStat{PacketSizes: bytes.Repeat([]byte{1, 2, 3}, 4000)}}}}).Append(nil)
	if err != nil {
		t.Fatal(err)
	}
	src := &wire.StreamSource{Logger: testLogger(), Create: func(string, string) (wire.RawStream, error) { return cannedStream(answer), nil }}
	tools := ReadTools(src, []string{"stats_get"})
	if len(tools) != 1 {
		t.Fatalf("%d tools", len(tools))
	}
	got, err := tools[0].Exec(context.Background(), json.RawMessage(`{"common_name":"node1"}`))
	if err != nil || !strings.Contains(got, "node1.l4lb.example") || !strings.Contains(got, "not shown") || len(got) > 1000 {
		t.Fatalf("error %v, %d bytes: %.300s", err, len(got), got)
	}
}

package reconcile

import (
	"errors"
	"maps"
	"testing"
	"time"

	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
	"github.com/on-keyday/kscale/service/cplanefile"
)

const (
	sumA = "aaaaaaaaaaaa"
	sumB = "bbbbbbbbbbbb"
)

func loadedStat(items ...string) *pbstat.StatBatch {
	return &pbstat.StatBatch{Stats: []*pbstat.Stats{nil, {}, {DpObject: &pbstat.DpObjectStat{LoadedObjects: &pbstat.StringList{Items: items}}}}}
}

func TestLoadedObjects(t *testing.T) {
	got := LoadedObjects(loadedStat("balancer/lb=lb.o@sha256:"+sumA, "netdp/main=pinned:/sys/fs/bpf/x"))
	if len(got) != 1 || got[0] != (LoadedObject{"balancer/lb", "lb.o", sumA}) {
		t.Fatalf("got %+v", got)
	}
	if got := LoadedObjects(nil); got != nil {
		t.Fatalf("no stats: %+v", got)
	}
}

func TestObjectMismatches(t *testing.T) {
	lb := func(file, sum string) []LoadedObject { return []LoadedObject{{"balancer/lb", file, sum}} }
	for name, c := range map[string]struct {
		nodes map[string][]LoadedObject
		want  map[string]string
	}{
		"the same":    {map[string][]LoadedObject{"n1": lb("lb.o", sumA), "n2": lb("lb.o", sumA), "n3": nil}, nil},
		"other files": {map[string][]LoadedObject{"n1": lb("lb.o", sumA), "n2": lb("lb2.o", sumB)}, nil},
		"other roles": {map[string][]LoadedObject{"n1": lb("x.o", sumA), "n2": {{"netdp/main", "x.o", sumB}}}, nil},
		"one node differs": {map[string][]LoadedObject{"n3": lb("lb.o", sumA), "n1": lb("lb.o", sumA), "n2": lb("lb.o", sumB)},
			map[string]string{"balancer/lb=lb.o": "not the same on all nodes: sha256:" + sumB + " on n2; sha256:" + sumA + " on n1, n3"}},
		"agents of two builds": {map[string][]LoadedObject{"n1": lb("embedded", sumB), "n2": lb("embedded", sumA)},
			map[string]string{"balancer/lb=embedded": "not the same on all nodes: sha256:" + sumA + " on n2; sha256:" + sumB + " on n1"}},
	} {
		if got := ObjectMismatches(c.nodes); !maps.Equal(got, c.want) {
			t.Errorf("%s: got %v, want %v", name, got, c.want)
		}
	}
}

func TestOutdated(t *testing.T) {
	const declared = "sha256:" + sumB + "0123"
	for name, c := range map[string]struct {
		o    LoadedObject
		want string
	}{
		"current":  {LoadedObject{"balancer/lb", "lb.o", sumB}, ""},
		"l4lb":     {LoadedObject{"balancer/lb", "lb.o", sumA}, "balancer/lb runs lb.o@sha256:" + sumA + ", declared is sha256:" + sumB + ": loaded at the next l4lb_object push (apply, reconnect) or start"},
		"workload": {LoadedObject{"netdp/main", "netdp.o", sumA}, "netdp/main runs netdp.o@sha256:" + sumA + ", declared is sha256:" + sumB + ": the log of the node's agent says why it did not load that"},
	} {
		if got := c.o.Outdated(declared); got != c.want {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
	}
}

type digestFiles map[string]string

func (f digestFiles) Current(name string) (cplanefile.Descriptor, error) {
	if d, ok := f[name]; ok {
		return cplanefile.Descriptor{Digest: d}, nil
	}
	return cplanefile.Descriptor{}, errors.New("no such file")
}
func (digestFiles) ReadCurrent(string) ([]byte, cplanefile.Descriptor, error) {
	return nil, cplanefile.Descriptor{}, errors.New("not read")
}
func (digestFiles) OnUpload(func(string)) {}

type digestNodeFiles []*pbaccess.ResourceNodeFileActionGetResponseDTO

func (s digestNodeFiles) Desired() []*pbaccess.ResourceNodeFileActionGetResponseDTO { return s }
func (digestNodeFiles) OnChange(func())                                             {}
func (digestNodeFiles) Generation() uint64                                          { return 1 }

type noCertificates struct{}

func (noCertificates) Desired() []*pbaccess.ResourceEdgeCertificateActionGetResponseDTO { return nil }
func (noCertificates) OnChange(func())                                                  {}

type balancerObjects []*pbaccess.ResourceL4LbObjectActionGetResponseDTO

func (s balancerObjects) Desired() []*pbaccess.ResourceL4LbObjectActionGetResponseDTO { return s }
func (balancerObjects) OnChange(func())                                               {}
func (balancerObjects) Generation() uint64                                            { return 1 }

type netdpSelections []*pbaccess.ResourceWorkloadNetdpObjectActionGetResponseDTO

func (s netdpSelections) Desired() []*pbaccess.ResourceWorkloadNetdpObjectActionGetResponseDTO {
	return s
}
func (netdpSelections) OnChange(func())    {}
func (netdpSelections) Generation() uint64 { return 1 }

type slotObjects []*pbaccess.ResourceDpObjectActionGetResponseDTO

func (s slotObjects) Desired() []*pbaccess.ResourceDpObjectActionGetResponseDTO { return s }
func (slotObjects) OnChange(func())                                             {}
func (slotObjects) Generation() uint64                                          { return 1 }

// The node's own entries count, and of its files those that are selected to run. "" is a
// content that cannot be told.
func TestObjectDeclarations(t *testing.T) {
	d := ObjectDeclarations{
		NodeFiles: digestNodeFiles{
			{Name: "all", Node: "*", CplaneFile: "v1.o", SaveAs: "x.o"},
			{Name: "canary1", Node: "l1", CplaneFile: "v2.o", SaveAs: "dir/x.o"},
			{Name: "canary2", Node: "w1", CplaneFile: "v2.o", SaveAs: "x.o"},
			{Name: "gone", Node: "*", CplaneFile: "gone.o", SaveAs: "gone.o"},
			{Name: "tie1", Node: "*", CplaneFile: "v1.o", SaveAs: "tie.o"},
			{Name: "tie2", Node: "*", CplaneFile: "v2.o", SaveAs: "tie.o"},
		},
		Balancer: balancerObjects{
			{Node: "l4lb/*", Object: "x.o", CryptoObject: "gone.o"},
			{Node: "l3", Object: "tie.o", CryptoObject: "undelivered.o"},
			{Node: "l4"}, // the embedded pair
		},
		Netdp:     netdpSelections{{Node: "*", Object: "x.o"}},
		DpObjects: slotObjects{{Name: "slot", Node: "w3", Slot: "netdp", Files: []string{"main=v2.o"}}},
		Certs:     noCertificates{},
		Files:     digestFiles{"v1.o": "sha256:1", "v2.o": "sha256:2"},
	}
	for _, c := range []struct {
		dpType, cn string
		want       map[string]string
	}{
		{"l4lb", "l1", map[string]string{"balancer/lb=x.o": "sha256:2", "balancer/crypto=gone.o": ""}},
		{"l4lb", "l2", map[string]string{"balancer/lb=x.o": "sha256:1", "balancer/crypto=gone.o": ""}},
		{"l4lb", "l3", map[string]string{"balancer/lb=tie.o": ""}},
		{"l4lb", "l4", nil},
		{"workload", "w1", map[string]string{"netdp/main=x.o": "sha256:2"}},
		{"workload", "w2", map[string]string{"netdp/main=x.o": "sha256:1"}},
		{"workload", "w3", map[string]string{"netdp/main=v2.o": "sha256:2"}},
		{"dns", "d1", nil},
	} {
		if got := d.For(c.dpType, c.cn); !maps.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.cn, got, c.want)
		}
	}
}

// A push that failed for some files says for which, also beyond those its message names.
func TestItemFailed(t *testing.T) {
	s := NewStatus()
	if s.ItemFailed("node_file", "n", "a") {
		t.Error("failed before any push")
	}
	fails := []string{"1: x", "2: x", "3: x", "4: x", "5: x", "dir/z: x"}
	s.Record("node_file", "n", 1, time.Now(), pushFailures(fails, []string{"1", "2", "3", "4", "5", "z"}))
	if !s.ItemFailed("node_file", "n", "z") || s.ItemFailed("node_file", "n", "a") || s.ItemFailed("node_file", "other", "z") {
		t.Error("want z failed on n alone")
	}
	s.Record("node_file", "n", 2, time.Now(), errors.New("no items named"))
	if !s.ItemFailed("node_file", "n", "a") {
		t.Error("an error that names no items is about any")
	}
	s.Record("node_file", "n", 3, time.Now(), pushFailures(nil, nil))
	if s.ItemFailed("node_file", "n", "z") {
		t.Error("failed after a push that succeeded")
	}
}

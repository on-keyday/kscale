package reconcile

import (
	"errors"
	"maps"
	"testing"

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

func TestOutdatedObjects(t *testing.T) {
	files := map[string]string{"lb.o": "sha256:" + sumB + "0123", "crypto.o": "sha256:" + sumA + "0123"}
	crypto := LoadedObject{"balancer/crypto", "crypto.o", sumA}
	for name, c := range map[string]struct {
		objects []LoadedObject
		want    string
		rest    int
	}{
		"current":       {[]LoadedObject{crypto, {"balancer/lb", "lb.o", sumB}}, "", 0},
		"undeclared":    {[]LoadedObject{{"balancer/lb", "embedded", sumA}}, "", 1},
		"another slot":  {[]LoadedObject{{"netdp/main", "lb.o", sumA}}, "", 1},
		"an older file": {[]LoadedObject{crypto, {"balancer/lb", "lb.o", sumA}}, "balancer/lb runs lb.o@sha256:" + sumA + ", node_file has sha256:" + sumB + ": loaded at the next l4lb_object push (apply, reconnect) or start", 0},
	} {
		if got, rest := OutdatedObjects(c.objects, files); got != c.want || len(rest) != c.rest {
			t.Errorf("%s: got %q and %v, want %q and %d", name, got, rest, c.want, c.rest)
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

// The node's own entries count, and of its files those that its l4lb_object selects; what
// cannot be delivered is not compared.
func TestBalancerFileDigests(t *testing.T) {
	store := digestNodeFiles{
		{Name: "all", Node: "l4lb/*", CplaneFile: "lb-v1.o", SaveAs: "lb.o"},
		{Name: "canary", Node: "n1", CplaneFile: "lb-v2.o", SaveAs: "dir/lb.o"},
		{Name: "gone", Node: "*", CplaneFile: "gone.o", SaveAs: "gone.o"},
		{Name: "tie1", Node: "*", CplaneFile: "lb-v1.o", SaveAs: "tie.o"},
		{Name: "tie2", Node: "*", CplaneFile: "lb-v2.o", SaveAs: "tie.o"},
	}
	objects := balancerObjects{
		{Node: "l4lb/*", Object: "lb.o", CryptoObject: "gone.o"},
		{Node: "n3", Object: "tie.o"},
		{Node: "n4"}, // the embedded pair
	}
	files := digestFiles{"lb-v1.o": "sha256:1", "lb-v2.o": "sha256:2"}
	for _, c := range []struct {
		dpType, cn string
		want       map[string]string
	}{
		{"l4lb", "n1", map[string]string{"lb.o": "sha256:2"}},
		{"l4lb", "n2", map[string]string{"lb.o": "sha256:1"}},
		{"l4lb", "n3", nil},
		{"l4lb", "n4", nil},
		{"workload", "n5", nil},
	} {
		if got := BalancerFileDigests(objects, store, noCertificates{}, files, c.dpType, c.cn); !maps.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.cn, got, c.want)
		}
	}
	if got := BalancerFileDigests(balancerObjects{}, store, noCertificates{}, files, "l4lb", "n1"); len(got) != 0 {
		t.Errorf("no l4lb_object: %v", got)
	}
}

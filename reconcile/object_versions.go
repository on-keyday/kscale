package reconcile

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/on-keyday/kscale/dpbroker"
	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
	"github.com/on-keyday/kscale/service/cplanefile"
)

// LoadedObject is one eBPF object that a node reports to run (Stats
// dp_object.loaded_objects, "<slot>/<role>=<file>@sha256:<12 hex>").
type LoadedObject struct {
	Role string // "<slot>/<role>"
	File string
	Sum  string // the first 12 hex digits of its SHA-256
}

// Name is what nodes are compared by: "<slot>/<role>=<file>".
func (o LoadedObject) Name() string { return o.Role + "=" + o.File }

// The Roles of the objects that l4lb_object and workload_netdp_object select. A dp_object
// can select one for netdpRole too, and for any other slot.
const (
	balancerRole       = "balancer/lb"
	balancerCryptoRole = "balancer/crypto"
	netdpRole          = "netdp/main"
)

// Selectors is the resources that select the object for o's role on a node.
func (o LoadedObject) Selectors() []string {
	switch o.Role {
	case balancerRole, balancerCryptoRole:
		return []string{L4LbObjectResource}
	case netdpRole:
		return []string{"dp_object", "workload_netdp_object"}
	}
	return []string{"dp_object"}
}

// LoadedObjects is the objects in a node's stats. One without a digest (a datapath that
// an earlier agent pinned) is left out.
func LoadedObjects(batch *pbstat.StatBatch) []LoadedObject {
	if batch == nil {
		return nil
	}
	var out []LoadedObject
	for _, st := range batch.Stats {
		if st == nil || st.DpObject == nil || st.DpObject.LoadedObjects == nil {
			continue
		}
		for _, item := range st.DpObject.LoadedObjects.Items {
			role, object, _ := strings.Cut(item, "=")
			i := strings.LastIndex(object, "@sha256:")
			if i < 0 {
				continue
			}
			out = append(out, LoadedObject{Role: role, File: object[:i], Sum: object[i+len("@sha256:"):]})
		}
	}
	return out
}

// ObjectMismatches compares the nodes (common name -> objects): for each
// "<slot>/<role>=<file>" that does not have the same content on all nodes that run it, which
// nodes run which. Files of different names are not compared: they were declared, or one is
// an embedded object that stands in for a refused one. An object with a declared content is
// judged by that instead (Outdated) and is not to be among them: nodes may be declared
// different ones.
func ObjectMismatches(nodes map[string][]LoadedObject) map[string]string {
	on := map[string]map[string][]string{} // object -> digest -> nodes
	for cn, objects := range nodes {
		for _, o := range objects {
			object := o.Name()
			if on[object] == nil {
				on[object] = map[string][]string{}
			}
			on[object][o.Sum] = append(on[object][o.Sum], cn)
		}
	}
	out := map[string]string{}
	for object, bySum := range on {
		if len(bySum) < 2 {
			continue
		}
		sums := make([]string, 0, len(bySum))
		for sum, cns := range bySum {
			slices.Sort(cns)
			sums = append(sums, sum)
		}
		// The fewest nodes first: a notice may cut the end.
		slices.SortFunc(sums, func(a, b string) int {
			if d := len(bySum[a]) - len(bySum[b]); d != 0 {
				return d
			}
			return strings.Compare(a, b)
		})
		parts := make([]string, len(sums))
		for i, sum := range sums {
			parts[i] = "sha256:" + sum + " on " + strings.Join(bySum[sum], ", ")
		}
		out[object] = "not the same on all nodes: " + strings.Join(parts, "; ")
	}
	return out
}

// Outdated says that o has another content than digest ("sha256:<hex>"), which is declared
// for it, "" if it has that one.
//
// An l4lb keeps what it runs until the next push of l4lb_object or start, whichever comes
// first, and takes the file as it is then. A workload node loads a new content when it
// arrives, so there it was refused.
func (o LoadedObject) Outdated(digest string) string {
	sum := strings.TrimPrefix(digest, cplanefile.DigestPrefix)
	if strings.HasPrefix(sum, o.Sum) {
		return ""
	}
	why := "the log of the node's agent says why it did not load that"
	if o.Role == balancerRole || o.Role == balancerCryptoRole {
		why = "loaded at the next l4lb_object push (apply, reconnect) or start"
	}
	return fmt.Sprintf("%s runs %s@sha256:%s, declared is sha256:%.12s: %s", o.Role, o.File, o.Sum, sum, why)
}

// ObjectDeclarations is where the content of the nodes' eBPF objects is declared.
type ObjectDeclarations struct {
	Balancer  L4LbObjectDesired
	Netdp     WorkloadNetdpObjectDesired
	DpObjects DpObjectDesired
	NodeFiles NodeFileDesired
	Certs     EdgeCertificateDesired
	Files     NodeFileContent
}

// For is the digest ("sha256:<hex>") of each object declared for a node, by
// LoadedObject.Name. It is "" for one whose content cannot be told, as its node_file
// entries conflict or the cplane_file is not there: that is an error of the resource. An
// object from a file that nothing delivers is left out.
func (d ObjectDeclarations) For(dpType, commonName string) map[string]string {
	out := map[string]string{}
	digest := func(cplaneFile string) string {
		desc, err := d.Files.Current(cplaneFile)
		if err != nil {
			return ""
		}
		return desc.Digest
	}
	slots, _ := dpObjectsForNode(d.DpObjects.Desired(), dpType, commonName)
	for slot, item := range slots {
		for _, spec := range item.Files {
			if role, name, ok := strings.Cut(spec, "="); ok {
				out[LoadedObject{Role: slot + "/" + role, File: name}.Name()] = digest(name)
			}
		}
	}

	selected := map[string]string{} // role -> file in the node's store
	best := 0
	if dpbroker.Matches("l4lb", dpType) {
		for _, item := range d.Balancer.Desired() { // as L4LbObject picks it
			if spec := dpbroker.MatchSelector(item.Node, dpType, commonName); spec > best {
				best = spec
				selected[balancerRole], selected[balancerCryptoRole] = item.Object, item.CryptoObject
			}
		}
	}
	// The agent ignores workload_netdp_object while a dp_object has the slot.
	if dpbroker.Matches("workload", dpType) && slots["netdp"] == nil {
		for _, item := range d.Netdp.Desired() { // as WorkloadNetdpObject picks it
			if spec := dpbroker.MatchSelector(item.Node, dpType, commonName); spec > best {
				best = spec
				selected[netdpRole] = item.Object
			}
		}
	}
	if len(selected) == 0 {
		return out
	}
	delivered := nodeFilesFor(d.NodeFiles.Desired(), d.Certs.Desired(), dpType, commonName)
	for role, file := range selected {
		name := filepath.Base(file)
		f, ok := delivered[name]
		if file == "" || !ok {
			continue
		}
		object := LoadedObject{Role: role, File: name}.Name()
		if out[object] = ""; f.conflict == nil {
			out[object] = digest(f.item.CplaneFile)
		}
	}
	return out
}

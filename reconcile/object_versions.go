package reconcile

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/on-keyday/kscale/dpbroker"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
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

// balancerSlot starts the Role of the objects that l4lb_object selects.
const balancerSlot = "balancer/"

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
// nodes run which. Nodes that run files of different names were declared to, or run the
// embedded object in place of a refused one, which is reported as that. An object with a
// declared content of its own is judged by that instead (OutdatedObjects) and is not to be
// among objects: nodes may be declared different ones.
func ObjectMismatches(nodes map[string][]LoadedObject) map[string]string {
	on := map[string]map[string][]string{} // object -> digest -> nodes
	for cn, objects := range nodes {
		for _, o := range objects {
			object := o.Role + "=" + o.File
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

// OutdatedObjects says which of a node's balancer objects have another content than is
// declared for the file they were loaded from (files: BalancerFileDigests), "" if none has,
// and returns the objects that nothing is declared for. The l4lb keeps what it runs until
// the next push of l4lb_object or start, whichever comes first, and takes the file as it is
// then.
func OutdatedObjects(objects []LoadedObject, files map[string]string) (outdated string, undeclared []LoadedObject) {
	var out []string
	for _, o := range objects {
		digest, declared := files[o.File]
		if !declared || !strings.HasPrefix(o.Role, balancerSlot) {
			undeclared = append(undeclared, o)
			continue
		}
		if sum := strings.TrimPrefix(digest, cplanefile.DigestPrefix); !strings.HasPrefix(sum, o.Sum) {
			out = append(out, fmt.Sprintf("%s runs %s@sha256:%s, node_file has sha256:%.12s", o.Role, o.File, o.Sum, sum))
		}
	}
	if len(out) == 0 {
		return "", undeclared
	}
	slices.Sort(out)
	return strings.Join(out, "; ") + ": loaded at the next l4lb_object push (apply, reconnect) or start", undeclared
}

// BalancerFileDigests is the digest ("sha256:<hex>") of each file that l4lb_object selects
// on an l4lb and node_file declares there, by file name. A file that cannot be delivered is
// left out.
func BalancerFileDigests(objects L4LbObjectDesired, store NodeFileDesired, certs EdgeCertificateDesired, files NodeFileContent, dpType, commonName string) map[string]string {
	if !dpbroker.Matches("l4lb", dpType) {
		return nil
	}
	var selected *pbaccess.ResourceL4LbObjectActionGetResponseDTO // as L4LbObject picks it
	best := 0
	for _, item := range objects.Desired() {
		if spec := dpbroker.MatchSelector(item.Node, dpType, commonName); spec > best {
			best, selected = spec, item
		}
	}
	if selected == nil {
		return nil
	}
	declared := nodeFilesFor(store.Desired(), certs.Desired(), dpType, commonName)
	out := map[string]string{}
	for _, object := range []string{selected.Object, selected.CryptoObject} {
		name := filepath.Base(object)
		f, ok := declared[name]
		if object == "" || !ok || f.conflict != nil {
			continue
		}
		if d, err := files.Current(f.item.CplaneFile); err == nil {
			out[name] = d.Digest
		}
	}
	return out
}

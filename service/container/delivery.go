package container

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/on-keyday/kscale/dpbroker"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

// workloadDpType is the only dp_type whose agent runs containers.
const workloadDpType = "workload"

// targets returns the workload nodes among nodes (common_name -> dp_type) that
// any of selectors picks, by the match the container reconcile pushes with.
func targets(nodes map[string]string, selectors ...string) []string {
	var out []string
	for cn, dpType := range nodes {
		if dpType != workloadDpType {
			continue
		}
		for _, sel := range selectors {
			if dpbroker.MatchSelector(sel, workloadDpType, cn) > 0 {
				out = append(out, cn)
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

// checkNode refuses a node selector that by its form can never pick a workload node: an
// empty one, one of another dp_type ("popcache/*"), or one with no node name in it.
func checkNode(selector string) error {
	if selector == "" {
		return errors.New(`node is empty: name a workload node, or "workload/*" for all of them`)
	}
	if dpType, node, ok := strings.Cut(selector, "/"); ok && (dpType != workloadDpType || node == "" || strings.Contains(node, "/")) {
		return fmt.Errorf("node %q can match no workload node, and containers run on those: name one as workload/<node>", selector)
	}
	return nil
}

// nodeWarning says that a node selector picks no workload node that is declared
// (expected_node) or connected, "" if it picks one. The container is stored and goes to
// such a node once it connects. A mistyped name looks the same as a node that is yet to
// be declared or is undeclared and down for now, so this is no refusal.
func (s *Service) nodeWarning(selector string) string {
	if s.Nodes == nil {
		return ""
	}
	nodes := s.Nodes()
	if len(targets(nodes, selector)) > 0 {
		return ""
	}
	w := fmt.Sprintf("no declared (expected-node) or connected workload node matches %q now", selector)
	var other []string
	for cn, dpType := range nodes {
		if dpType != workloadDpType && dpbroker.MatchSelector(selector, dpType, cn) > 0 {
			other = append(other, cn+" ("+dpType+")")
		}
	}
	// "*" matches every node; that they are of other types says nothing about it.
	if len(other) > 0 && selector != "*" {
		sort.Strings(other)
		w += ", only " + strings.Join(other, ", ")
	}
	return w + "; one that does gets the container when it connects"
}

// Delivery is the store's Delivery hook: the workload nodes the change targets —
// those the stored entry's selector picks, and those the previous one picked
// (they get the container removed) — split by Reached into the ones that hold it
// and the ones that do not yet. Without Nodes or Reached
// it reports nothing.
func (s *Service) Delivery(gen uint64, prev, obj *pbaccess.ResourceContainerActionGetResponseDTO) (pushed, pending []string) {
	if s.Nodes == nil || s.Reached == nil {
		return nil, nil
	}
	selectors := []string{obj.Node}
	if prev != nil && prev.Node != obj.Node {
		selectors = append(selectors, prev.Node)
	}
	return s.Reached(gen, targets(s.Nodes(), selectors...))
}

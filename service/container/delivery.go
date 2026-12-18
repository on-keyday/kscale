package container

import (
	"fmt"
	"sort"
	"strings"

	"github.com/on-keyday/kscale/dpbroker"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

// workloadDpType is the only dp_type whose agent runs containers.
const workloadDpType = "workload"

// groupSelector reports whether selector names every workload node rather than
// one: such a container may be declared before any workload node exists.
func groupSelector(selector string) bool {
	return selector == "*" || selector == workloadDpType+"/*"
}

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

// checkNode refuses a node selector that picks no declared or connected workload
// node, unless it names the group ("*", "workload/*"): such a container would be
// stored and never sent anywhere, and a typo, a node that was never declared and
// a non-workload node all look like that. A node that is declared but not
// connected is a target: it gets the container when it connects (apply reports
// it in pending_on). Without Nodes there is nothing to check against.
func (s *Service) checkNode(selector string) error {
	if s.Nodes == nil || groupSelector(selector) {
		return nil
	}
	nodes := s.Nodes()
	if len(targets(nodes, selector)) > 0 {
		return nil
	}
	var other []string
	for cn, dpType := range nodes {
		if dpType != workloadDpType && dpbroker.MatchSelector(selector, dpType, cn) > 0 {
			other = append(other, cn+" ("+dpType+")")
		}
	}
	sort.Strings(other)
	if len(other) > 0 {
		return fmt.Errorf("node %q matches no workload node, only %s: containers run on workload nodes", selector, strings.Join(other, ", "))
	}
	return fmt.Errorf("node %q matches no declared (expected-node) or connected workload node; declare the node with expected-node apply if it has not connected yet", selector)
}

// Delivery is the store's Delivery hook: the workload nodes the change targets —
// those the stored entry's selector picks, and those the previous one picked
// (they get the container removed) — split by Reached into the ones the push
// reached and the ones that get it when they connect. Without Nodes or Reached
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

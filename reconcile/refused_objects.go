package reconcile

import (
	"slices"
	"strings"

	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
)

// L4LbObjectResource is the Status key the generated l4lb_object loop records under.
const L4LbObjectResource = "l4lb_object"

// HasErrorOf reports whether one of a node's errors is about resource.
func HasErrorOf(errs []string, resource string) bool {
	return slices.ContainsFunc(errs, func(e string) bool { return strings.HasPrefix(e, resource+": ") })
}

// WithRefusedObjects adds to a node's push errors the balancer objects its agent
// reports as refused (Stats dp_object.refused_objects). The push that selected them
// succeeded (an agent that is not started only stages them), so Status has no error
// for it. If it has one, that push already failed for the same reason.
func WithRefusedObjects(errs []string, batch *pbstat.StatBatch) []string {
	if batch == nil || HasErrorOf(errs, L4LbObjectResource) {
		return errs
	}
	for _, st := range batch.Stats {
		if st == nil || st.DpObject == nil || st.DpObject.RefusedObjects == nil {
			continue
		}
		for _, r := range st.DpObject.RefusedObjects.Items {
			errs = append(errs, L4LbObjectResource+": refused by the agent: "+r)
		}
	}
	return errs
}

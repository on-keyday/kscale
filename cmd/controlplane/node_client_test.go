package main

import (
	"testing"

	"github.com/on-keyday/kscale/access/predefined"
	"github.com/on-keyday/kscale/internal/demo"
)

// run's SetOnPeer adds a peer to the broker, and so to node_list, from which nodewatch
// reports undeclared nodes, only when its certificate's app is a dataplane type. This
// checks that no other client's app is one.
func TestOtherClientsAreNotNodes(t *testing.T) {
	for _, app := range append([]string{"metrics", "node_drainer"}, demo.ManagerRoles...) {
		if predefined.IsDataplaneType(app) {
			t.Errorf("%s counts as a dataplane node", app)
		}
	}
	if !predefined.IsDataplaneType("l4lb") {
		t.Error("l4lb does not count as a dataplane node")
	}
}

package main

import (
	"context"
	"log/slog"
	"reflect"
	"testing"

	"github.com/on-keyday/kscale/dpbroker"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/reconcile"
	"github.com/on-keyday/kscale/service/stats"
)

// The router ACL and the l4lb routes follow the same workload nodes, a node of another
// kind is none, and the readiness of the pools knows who is in them by a container.
func TestPublishSources(t *testing.T) {
	ctx := context.Background()
	s := newDesiredStores()
	const w1, n1 = "g1.workload.dp.system.kscale.local", "g1.net.dp.system.kscale.local"
	known := map[string]string{n1: "net"}
	ready := reconcile.NewPortReadiness(s.container, stats.NewCache(), dpbroker.New(), slog.New(slog.DiscardHandler))
	acls, routes := publishSources(s, func() map[string]string { return known }, ready)

	if _, err := s.container.Apply(ctx, &pbaccess.ResourceContainerActionApplyArgsDTO{Name: "web", Node: "*", Network: "pod", Ports: []string{"tcp:8443"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.netService.Apply(ctx, &pbaccess.ResourceNetServiceActionApplyArgsDTO{Name: "web", AclName: "edge", Ports: []string{"tcp:8443"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.connector.Apply(ctx, &pbaccess.ResourceConnectorActionApplyArgsDTO{Name: "web", Service: "web", Container: "web"}); err != nil {
		t.Fatal(err)
	}
	if got := acls.Desired(); len(got) != 1 || len(got[0].Ports) != 0 {
		t.Errorf("no workload node: ACLs = %v, want edge with no port", got)
	}
	known[w1] = "workload"
	if got := acls.Desired(); len(got) != 1 || !reflect.DeepEqual(got[0].Ports, []string{"tcp:8443"}) {
		t.Errorf("ACLs = %v", got)
	}
	if got := routes.Desired(); len(got) != 1 || !reflect.DeepEqual(got[0].Nodes, []string{w1}) {
		t.Errorf("routes = %v", got)
	}
	if ready.Follows == nil || !ready.Follows(w1, "tcp", 8443) || ready.Follows(w1, "udp", 8443) {
		t.Error("the readiness does not know that g1 is in the pool by its container")
	}
}

package netservice_test

import (
	"context"
	"strings"
	"testing"

	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/service/connector"
	"github.com/on-keyday/kscale/service/l4route"
	"github.com/on-keyday/kscale/service/netservice"
)

func errContains(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("err = %v, want one containing %q", err, want)
	}
}

// net_service apply refuses a port another service or an l4_route has, and an
// l4_route apply refuses a port a service has; a malformed declaration is refused.
func TestServiceApplyConflicts(t *testing.T) {
	ctx := context.Background()
	s := newStores()
	svc := &netservice.Service{Handlers: s.svc, Connectors: s.con, L4Routes: s.l4, OpenPorts: s.op}
	route := &l4route.Service{Handlers: s.l4, Claimed: func() []*pbaccess.ResourceL4RouteActionGetResponseDTO { return netservice.Claims(s.svc.Desired()) }}

	if _, err := svc.Apply(ctx, &pbaccess.ResourceNetServiceActionApplyArgsDTO{Name: "web", AclName: "edge", Ports: []string{"tcp:8443"}}); err != nil {
		t.Fatal(err)
	}
	// Re-applying the same service is not a conflict with itself.
	if _, err := svc.Apply(ctx, &pbaccess.ResourceNetServiceActionApplyArgsDTO{Name: "web", AclName: "edge", Ports: []string{"tcp:8443", "udp:4433"}}); err != nil {
		t.Fatal(err)
	}
	_, err := svc.Apply(ctx, &pbaccess.ResourceNetServiceActionApplyArgsDTO{Name: "web2", AclName: "edge", Ports: []string{"udp:4433"}})
	errContains(t, err, `already routed by "net_service/web"`)

	_, err = route.Apply(ctx, &pbaccess.ResourceL4RouteActionApplyArgsDTO{Name: "gpu", Port: "tcp:8443", Node: "net/g1"})
	errContains(t, err, `already routed by "net_service/web"`)

	s.route(t, "gpu", "tcp:9000", "net/g1")
	_, err = svc.Apply(ctx, &pbaccess.ResourceNetServiceActionApplyArgsDTO{Name: "web3", AclName: "edge", Ports: []string{"tcp:9000"}})
	errContains(t, err, `already routed by "gpu"`)

	for _, bad := range []*pbaccess.ResourceNetServiceActionApplyArgsDTO{
		{Name: "", AclName: "edge", Ports: []string{"tcp:1"}},
		{Name: "x", AclName: "", Ports: []string{"tcp:1"}},
		{Name: "x", AclName: "edge"},
		{Name: "x", AclName: "edge", Ports: []string{"icmp:echo"}},
	} {
		if _, err := svc.Apply(ctx, bad); err == nil {
			t.Errorf("apply %v succeeded", bad)
		}
	}
}

// Delete is refused while a connector names the service, cut or not.
func TestServiceDeleteRefusedWhileConnected(t *testing.T) {
	ctx := context.Background()
	s := newStores()
	svc := &netservice.Service{Handlers: s.svc, Connectors: s.con}
	s.service(t, "web", "edge", "tcp:8443")
	s.connector(t, "web-g1", "web", "net/g1", "cut")
	_, err := svc.Delete(ctx, &pbaccess.ResourceNetServiceActionDeleteArgsDTO{Name: "web"})
	errContains(t, err, "web-g1")
	s.deleteConnector(t, "web-g1")
	if _, err := svc.Delete(ctx, &pbaccess.ResourceNetServiceActionDeleteArgsDTO{Name: "web"}); err != nil {
		t.Fatal(err)
	}
}

// Connector apply: the service must exist, one connector per (service, node),
// the state is connected (the default, stored explicitly) or cut, and connecting
// a service whose ports policy denies is refused while cutting it is not.
func TestConnectorApply(t *testing.T) {
	ctx := context.Background()
	s := newStores()
	con := &connector.Service{Handlers: s.con, Services: s.svc}
	s.service(t, "web", "edge", "tcp:8443")
	s.service(t, "ssh", "edge", "tcp:22") // stored without the gate (as a restore would)
	s.service(t, "ctl", "edge", "udp:9443")

	resp, err := con.Apply(ctx, &pbaccess.ResourceConnectorActionApplyArgsDTO{Name: "web-g1", Service: "web", Node: "net/g1"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.State != netservice.StateConnected {
		t.Errorf("state = %q, want %q", resp.State, netservice.StateConnected)
	}
	_, err = con.Apply(ctx, &pbaccess.ResourceConnectorActionApplyArgsDTO{Name: "web-g1b", Service: "web", Node: "net/g1"})
	errContains(t, err, "already has node")
	_, err = con.Apply(ctx, &pbaccess.ResourceConnectorActionApplyArgsDTO{Name: "x", Service: "nope", Node: "net/g1"})
	errContains(t, err, "not declared")
	_, err = con.Apply(ctx, &pbaccess.ResourceConnectorActionApplyArgsDTO{Name: "x", Service: "web", Node: "net/*"})
	errContains(t, err, "wildcard")
	_, err = con.Apply(ctx, &pbaccess.ResourceConnectorActionApplyArgsDTO{Name: "x", Service: "web", Node: "net/g2", State: "draining"})
	errContains(t, err, "state")

	for _, svc := range []string{"ssh", "ctl"} {
		_, err = con.Apply(ctx, &pbaccess.ResourceConnectorActionApplyArgsDTO{Name: svc + "-g1", Service: svc, Node: "net/g1"})
		errContains(t, err, "permission denied")
		if _, err := con.Apply(ctx, &pbaccess.ResourceConnectorActionApplyArgsDTO{Name: svc + "-g1", Service: svc, Node: "net/g1", State: "cut"}); err != nil {
			t.Errorf("cut connector for %s: %v", svc, err)
		}
	}
}

// A pool takes at most l4route.MaxNodes connected connectors.
func TestConnectorPoolLimit(t *testing.T) {
	ctx := context.Background()
	s := newStores()
	con := &connector.Service{Handlers: s.con, Services: s.svc}
	s.service(t, "web", "edge", "tcp:8443")
	for i := 0; i < l4route.MaxNodes; i++ {
		n := string(rune('a' + i))
		if _, err := con.Apply(ctx, &pbaccess.ResourceConnectorActionApplyArgsDTO{Name: n, Service: "web", Node: "net/" + n}); err != nil {
			t.Fatal(err)
		}
	}
	_, err := con.Apply(ctx, &pbaccess.ResourceConnectorActionApplyArgsDTO{Name: "z", Service: "web", Node: "net/z"})
	errContains(t, err, "at most")
	if _, err := con.Apply(ctx, &pbaccess.ResourceConnectorActionApplyArgsDTO{Name: "z", Service: "web", Node: "net/z", State: "cut"}); err != nil {
		t.Errorf("cut past the limit: %v", err)
	}
}

package netservice_test

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/on-keyday/kscale/access/predefined"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/service/connector"
	"github.com/on-keyday/kscale/service/l4route"
	"github.com/on-keyday/kscale/service/netservice"
	"github.com/on-keyday/kscale/service/openport"
)

// stores is one of each store the derivation reads, written through the bare
// generated handlers (no apply-time checks) so a test can set up any state.
type stores struct {
	op  *openport.Handlers
	svc *netservice.Handlers
	con *connector.Handlers
	l4  *l4route.Handlers
}

func newStores() *stores {
	return &stores{op: openport.New(), svc: netservice.New(), con: connector.New(), l4: l4route.New()}
}

func (s *stores) openPort(t *testing.T, acl string, ports ...string) {
	t.Helper()
	if _, err := s.op.Apply(context.Background(), &pbaccess.ResourceOpenPortActionApplyArgsDTO{AclName: acl, Ports: ports}); err != nil {
		t.Fatal(err)
	}
}

func (s *stores) service(t *testing.T, name, acl string, ports ...string) {
	t.Helper()
	if _, err := s.svc.Apply(context.Background(), &pbaccess.ResourceNetServiceActionApplyArgsDTO{Name: name, AclName: acl, Ports: ports}); err != nil {
		t.Fatal(err)
	}
}

func (s *stores) connector(t *testing.T, name, svc, node, state string) {
	t.Helper()
	if _, err := s.con.Apply(context.Background(), &pbaccess.ResourceConnectorActionApplyArgsDTO{Name: name, Service: svc, Node: node, State: state}); err != nil {
		t.Fatal(err)
	}
}

func (s *stores) deleteConnector(t *testing.T, name string) {
	t.Helper()
	if _, err := s.con.Delete(context.Background(), &pbaccess.ResourceConnectorActionDeleteArgsDTO{Name: name}); err != nil {
		t.Fatal(err)
	}
}

func (s *stores) route(t *testing.T, name, port string, nodes ...string) {
	t.Helper()
	if _, err := s.l4.Apply(context.Background(), &pbaccess.ResourceL4RouteActionApplyArgsDTO{Name: name, Port: port, Nodes: nodes}); err != nil {
		t.Fatal(err)
	}
}

func (s *stores) acls() map[string][]string {
	src := &netservice.ACLSource{OpenPorts: s.op, Services: s.svc, Connectors: s.con}
	out := map[string][]string{}
	for _, a := range src.Desired() {
		out[a.AclName] = a.Ports
	}
	return out
}

func (s *stores) routes() map[string][]string {
	src := &netservice.RouteSource{Routes: s.l4, Services: s.svc, Connectors: s.con}
	out := map[string][]string{}
	for _, r := range src.Desired() {
		out[r.Port] = l4route.Members(r.Node, r.Nodes)
	}
	return out
}

// One service with two connected connectors: its ports join the ACL open_port
// declares and each becomes a route over both nodes. Cutting one connector takes
// its node out of the pool and leaves the ports open; cutting the last (or
// deleting it) closes the ports and removes the routes, while open_port's own
// port stays.
func TestDeriveConnectedCutDeleted(t *testing.T) {
	s := newStores()
	s.openPort(t, "edge", "tcp:80")
	s.service(t, "web", "edge", "tcp:8443", "udp:4433")
	s.connector(t, "web-g1", "web", "net/g1", "connected")
	s.connector(t, "web-g2", "web", "net/g2", "") // empty state reads as connected

	if got, want := s.acls(), map[string][]string{"edge": {"tcp:80", "tcp:8443", "udp:4433"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("connected: ACLs = %v, want %v", got, want)
	}
	if got, want := s.routes(), map[string][]string{"tcp:8443": {"net/g1", "net/g2"}, "udp:4433": {"net/g1", "net/g2"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("connected: routes = %v, want %v", got, want)
	}
	// What the open_port loop parses and pushes.
	for _, a := range (&netservice.ACLSource{OpenPorts: s.op, Services: s.svc, Connectors: s.con}).Desired() {
		if _, err := openport.ParsePorts(a.Ports); err != nil {
			t.Errorf("ACL %s: %v", a.AclName, err)
		}
	}

	s.connector(t, "web-g2", "web", "net/g2", "cut")
	if got, want := s.acls(), map[string][]string{"edge": {"tcp:80", "tcp:8443", "udp:4433"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("one cut: ACLs = %v, want %v", got, want)
	}
	if got, want := s.routes(), map[string][]string{"tcp:8443": {"net/g1"}, "udp:4433": {"net/g1"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("one cut: routes = %v, want %v", got, want)
	}

	s.connector(t, "web-g1", "web", "net/g1", "cut")
	if got, want := s.acls(), map[string][]string{"edge": {"tcp:80"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("all cut: ACLs = %v, want %v", got, want)
	}
	if got := s.routes(); len(got) != 0 {
		t.Errorf("all cut: routes = %v, want none", got)
	}

	s.connector(t, "web-g1", "web", "net/g1", "connected")
	s.deleteConnector(t, "web-g1")
	s.deleteConnector(t, "web-g2")
	if got, want := s.acls(), map[string][]string{"edge": {"tcp:80"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("deleted: ACLs = %v, want %v", got, want)
	}
	if got := s.routes(); len(got) != 0 {
		t.Errorf("deleted: routes = %v, want none", got)
	}
}

// With no service declared, the merged sets are exactly open_port's ACLs and the
// l4_routes, as before the derivation existed.
func TestDeriveOnlyOpenPortAndL4Route(t *testing.T) {
	s := newStores()
	s.openPort(t, "edge", "tcp:80", "tcp:8539@203.0.113.5", "icmp:echo")
	s.openPort(t, "mgmt", "udp:53")
	s.route(t, "gpu", "tcp:8443", "net/g1", "net/g2")
	s.route(t, "dns", "udp:5353", "net/g3")
	// A service no connector names yet changes nothing either.
	s.service(t, "later", "other-acl", "tcp:9000")

	got := (&netservice.ACLSource{OpenPorts: s.op, Services: s.svc, Connectors: s.con}).Desired()
	want := s.op.Desired()
	byName := map[string]*pbaccess.ResourceOpenPortActionGetResponseDTO{}
	for _, a := range want {
		byName[a.AclName] = a
	}
	if len(got) != len(want) {
		t.Fatalf("ACLs = %v, want %v", got, want)
	}
	for _, a := range got {
		if w := byName[a.AclName]; w == nil || !reflect.DeepEqual(a.Ports, w.Ports) {
			t.Errorf("ACL %s = %v, want %v", a.AclName, a.Ports, w)
		}
	}
	routes := (&netservice.RouteSource{Routes: s.l4, Services: s.svc, Connectors: s.con}).Desired()
	wantRoutes := map[string]*pbaccess.ResourceL4RouteActionGetResponseDTO{}
	for _, r := range s.l4.Desired() {
		wantRoutes[r.Name] = r
	}
	if len(routes) != len(wantRoutes) {
		t.Fatalf("routes = %v, want the l4_routes %v", routes, s.l4.Desired())
	}
	for _, r := range routes {
		if w := wantRoutes[r.Name]; w != r { // the same declaration, passed through
			t.Errorf("route %v, want the l4_route %v", r, w)
		}
	}
}

// A service whose ACL nothing else declares is pushed with no port while none of
// its connectors is connected (so the router closes what it opened), and keeps
// being pushed empty after the service is gone.
func TestACLSourceClosesServiceOnlyACL(t *testing.T) {
	s := newStores()
	src := &netservice.ACLSource{OpenPorts: s.op, Services: s.svc, Connectors: s.con}
	s.service(t, "web", "svc-acl", "tcp:8443")
	s.connector(t, "web-g1", "web", "net/g1", "connected")
	if got := src.Desired(); len(got) != 1 || !reflect.DeepEqual(got[0].Ports, []string{"tcp:8443"}) {
		t.Fatalf("connected: %v", got)
	}
	s.deleteConnector(t, "web-g1")
	if got := src.Desired(); len(got) != 1 || got[0].AclName != "svc-acl" || len(got[0].Ports) != 0 {
		t.Fatalf("no connector: %v, want svc-acl with no port", got)
	}
	if _, err := s.svc.Delete(context.Background(), &pbaccess.ResourceNetServiceActionDeleteArgsDTO{Name: "web"}); err != nil {
		t.Fatal(err)
	}
	if got := src.Desired(); len(got) != 1 || got[0].AclName != "svc-acl" || len(got[0].Ports) != 0 {
		t.Fatalf("service deleted: %v, want svc-acl still pushed with no port", got)
	}
}

// A port an l4_route already routes stays the l4_route's: the service's route
// for it is left out and reported; its other port is routed.
func TestRoutesL4RouteWins(t *testing.T) {
	s := newStores()
	s.route(t, "gpu", "tcp:8443", "net/g9")
	s.service(t, "web", "edge", "tcp:8443", "tcp:9000")
	s.connector(t, "web-g1", "web", "net/g1", "connected")
	routes, problems := netservice.Routes(s.l4.Desired(), s.svc.Desired(), s.con.Desired(), netservice.Placement{})
	got := map[string][]string{}
	for _, r := range routes {
		got[r.Port] = l4route.Members(r.Node, r.Nodes)
	}
	if want := map[string][]string{"tcp:8443": {"net/g9"}, "tcp:9000": {"net/g1"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("routes = %v, want %v", got, want)
	}
	if len(problems) != 1 || !strings.Contains(problems[0], "already routed by gpu") {
		t.Errorf("problems = %v", problems)
	}
}

// A service stored without the apply gate (restored, or older than a policy) and
// naming a control or ssh port: the derivation neither opens nor routes that
// port, and says so.
func TestDeriveDropsDeniedPorts(t *testing.T) {
	s := newStores()
	s.service(t, "bad", "edge", "tcp:22", "udp:9443", "tcp:8443")
	s.connector(t, "bad-g1", "bad", "net/g1", "connected")
	if got, want := s.acls(), map[string][]string{"edge": {"tcp:8443"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("ACLs = %v, want %v", got, want)
	}
	if got, want := s.routes(), map[string][]string{"tcp:8443": {"net/g1"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("routes = %v, want %v", got, want)
	}
	_, problems := netservice.Routes(nil, s.svc.Desired(), s.con.Desired(), netservice.Placement{})
	if len(problems) != 2 {
		t.Errorf("problems = %v, want the two denied ports", problems)
	}
}

// A service the CP has not opened anything for leaves the router's ACL alone:
// no connector yet means no entry; a cut connector means an entry without the
// service's ports (closing what it opened).
func TestACLUntouchedUntilConnected(t *testing.T) {
	s := newStores()
	s.service(t, "web", "kept-by-hand", "tcp:8443")
	if got := s.acls(); len(got) != 0 {
		t.Errorf("no connector: ACLs = %v, want none", got)
	}
	s.connector(t, "web-g1", "web", "net/g1", "cut")
	if got, want := s.acls(), map[string][]string{"kept-by-hand": {}}; !reflect.DeepEqual(got, want) {
		t.Errorf("cut: ACLs = %v, want %v", got, want)
	}
}

func TestValidateACLName(t *testing.T) {
	if err := netservice.Validate("web", "edge-in_1.v4", []string{"tcp:8443"}); err != nil {
		t.Errorf("plain name refused: %v", err)
	}
	for _, bad := range []string{"edge in", "edge\nreload", "edge;x", strings.Repeat("a", 65)} {
		if err := netservice.Validate("web", bad, []string{"tcp:8443"}); err == nil {
			t.Errorf("acl_name %q accepted", bad)
		}
	}
}

func TestDenied(t *testing.T) {
	got := netservice.Denied([]string{"tcp:22", "tcp:23", "udp:9443", "tcp:9444", "tcp:9091", "tcp:6060", "tcp:8443", "udp:4433", "tcp:80"})
	want := []string{"tcp:22", "tcp:23", "udp:9443", "tcp:9444", "tcp:9091", "tcp:6060"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Denied = %v, want %v", got, want)
	}
}

// Every deny policy on open_port apply is on net_service apply too: the
// derived path to the router ACL is under the same lists.
func TestNetServiceApplyHasOpenPortDenies(t *testing.T) {
	names := func(res string) map[string]bool {
		pl := predefined.PolicyMap[res]["apply"]
		if pl == nil {
			t.Fatalf("no apply policies for %s", res)
		}
		out := map[string]bool{}
		for _, p := range pl.Deny {
			out[p.Name()] = true
		}
		return out
	}
	op, ns := names(predefined.ResourceOpenPort), names(predefined.ResourceNetService)
	if len(op) == 0 {
		t.Fatal("open_port apply has no deny policy")
	}
	for n := range op {
		if !ns[n] {
			t.Errorf("deny policy %s is on open_port apply but not on net_service apply", n)
		}
	}
}

func TestParsePorts(t *testing.T) {
	if got, err := netservice.ParsePorts([]string{"tcp:8443", "udp:4433"}); err != nil || !reflect.DeepEqual(got, []string{"tcp:8443", "udp:4433"}) {
		t.Errorf("ParsePorts = %v, %v", got, err)
	}
	for _, bad := range [][]string{nil, {"icmp:echo"}, {"tcp:8443@203.0.113.5"}, {"tcp:08443"}, {"tcp:8443", "tcp:8443"}, {"sctp:1"}} {
		if _, err := netservice.ParsePorts(bad); err == nil {
			t.Errorf("ParsePorts(%v) succeeded", bad)
		}
	}
}

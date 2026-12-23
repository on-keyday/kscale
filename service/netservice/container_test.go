package netservice_test

import (
	"context"
	"reflect"
	"strings"
	"testing"

	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/service/connector"
	"github.com/on-keyday/kscale/service/container"
	"github.com/on-keyday/kscale/service/netservice"
)

const (
	w1 = "g1.workload.dp.system.kscale.local"
	w2 = "g2.workload.dp.system.kscale.local"
	w3 = "g3.workload.dp.system.kscale.local"
)

// placed is stores with containers and the workload nodes they can be on.
type placed struct {
	*stores
	ctr   *container.Handlers
	nodes []string
	acl   *netservice.ACLSource
	src   *netservice.RouteSource
}

func newPlaced(nodes ...string) *placed {
	p := &placed{stores: newStores(), ctr: container.New(), nodes: nodes}
	p.acl = &netservice.ACLSource{OpenPorts: p.op, Services: p.svc, Connectors: p.con, Containers: p.ctr}
	p.src = &netservice.RouteSource{Routes: p.l4, Services: p.svc, Connectors: p.con, Containers: p.ctr, Nodes: func() []string { return p.nodes }}
	return p
}

func (p *placed) container(t *testing.T, name, node, network, image string, ports ...string) {
	t.Helper()
	if _, err := p.ctr.Apply(context.Background(), &pbaccess.ResourceContainerActionApplyArgsDTO{Name: name, Node: node, Network: network, Image: image, Ports: ports}); err != nil {
		t.Fatal(err)
	}
}

func (p *placed) connect(t *testing.T, name, svc, ctr, state string) {
	t.Helper()
	if _, err := p.con.Apply(context.Background(), &pbaccess.ResourceConnectorActionApplyArgsDTO{Name: name, Service: svc, Container: ctr, State: state}); err != nil {
		t.Fatal(err)
	}
}

func (p *placed) want(t *testing.T, what string, acl []string, routes map[string][]string) {
	t.Helper()
	var ports []string
	for _, a := range p.acl.Desired() {
		ports = append(ports, a.Ports...)
	}
	if strings.Join(ports, " ") != strings.Join(acl, " ") {
		t.Errorf("%s: open ports = %v, want %v", what, ports, acl)
	}
	got := map[string][]string{}
	for _, r := range p.src.Desired() {
		got[r.Port] = r.Nodes
	}
	if !reflect.DeepEqual(got, routes) {
		t.Errorf("%s: routes = %v, want %v", what, got, routes)
	}
}

// A connector that names a container stands for the nodes the container is
// declared on: the pool follows the nodes and the container's node selector, and
// the ports close when the container is gone.
func TestContainerBackendFollows(t *testing.T) {
	p := newPlaced(w2, w1)
	p.container(t, "web", "workload/*", "pod", "a", "tcp:8443")
	p.service(t, "web", "edge", "tcp:8443")
	p.connect(t, "web", "web", "web", "")
	open := []string{"tcp:8443"}
	p.want(t, "two nodes", open, map[string][]string{"tcp:8443": {w1, w2}})
	p.nodes = []string{w1, w2, w3}
	p.want(t, "a third node", open, map[string][]string{"tcp:8443": {w1, w2, w3}})
	p.nodes = []string{w1, w3}
	p.want(t, "g2 gone", open, map[string][]string{"tcp:8443": {w1, w3}})
	p.container(t, "web", "workload/g3", "pod", "a", "tcp:8443")
	p.want(t, "moved to g3", open, map[string][]string{"tcp:8443": {w3}})

	// No known node: the route stays, with a member that cannot resolve, so that
	// a control plane that just started waits for the nodes.
	p.nodes = nil
	p.want(t, "no node", open, map[string][]string{"tcp:8443": {"workload/*"}})
	p.nodes = []string{w1, w2, w3}

	p.connect(t, "web", "web", "web", "cut")
	p.want(t, "cut", nil, map[string][]string{})
	p.connect(t, "web", "web", "web", "connected")
	p.container(t, "web", "workload/g3", "pod", "a", "tcp:9000")
	p.want(t, "the container lost the port", nil, map[string][]string{})
	p.container(t, "web", "workload/g3", "host", "a", "tcp:8443")
	p.want(t, "host network", nil, map[string][]string{})
	if _, err := p.ctr.Delete(context.Background(), &pbaccess.ResourceContainerActionDeleteArgsDTO{Name: "web"}); err != nil {
		t.Fatal(err)
	}
	p.want(t, "deleted", nil, map[string][]string{})
	_, problems := netservice.Routes(nil, p.svc.Desired(), p.con.Desired(), p.src.Placement())
	if len(problems) != 1 || !strings.Contains(problems[0], `net_service/web tcp:8443: container "web" is not declared: not a backend`) {
		t.Errorf("problems = %q", problems)
	}
	p.container(t, "web", "workload/g3", "pod", "b", "tcp:8443")
	p.want(t, "declared again", open, map[string][]string{"tcp:8443": {w3}})
}

// A service can have named nodes and containers at once; each container is a
// backend of the ports it declares, a named node of all of them.
func TestContainerBackendMixed(t *testing.T) {
	p := newPlaced(w1, w2)
	p.container(t, "web", "workload/*", "pod", "a", "tcp:8443")
	p.container(t, "quic", "workload/g2", "pod", "a", "udp:4433")
	p.service(t, "web", "edge", "tcp:8443", "udp:4433")
	p.connect(t, "a", "web", "web", "")
	p.connect(t, "b", "web", "quic", "")
	p.want(t, "two containers", []string{"tcp:8443", "udp:4433"}, map[string][]string{"tcp:8443": {w1, w2}, "udp:4433": {w2}})
	p.connect(t, "b", "web", "quic", "cut")
	p.want(t, "quic cut", []string{"tcp:8443"}, map[string][]string{"tcp:8443": {w1, w2}})
	p.connector(t, "c", "web", "workload/g1", "")
	p.want(t, "a named node", []string{"tcp:8443", "udp:4433"}, map[string][]string{"tcp:8443": {"workload/g1", w2}, "udp:4433": {"workload/g1"}})

	p.connector(t, "c", "web", "net/g1", "") // the same machine, by its net agent
	p.want(t, "a net agent", []string{"tcp:8443", "udp:4433"}, map[string][]string{"tcp:8443": {"net/g1", w2}, "udp:4433": {"net/g1"}})

	for _, c := range []struct {
		cn, proto string
		port      uint16
		want      bool
	}{
		{w1, "tcp", 8443, false}, // named as well
		{w2, "tcp", 8443, true},
		{w2, "udp", 4433, false}, // cut
		{w2, "tcp", 9000, false},
	} {
		if got := p.src.Follows(c.cn, c.proto, c.port); got != c.want {
			t.Errorf("Follows(%s, %s:%d) = %v", c.cn, c.proto, c.port, got)
		}
	}
}

// The l4_route loop runs for a container change only when it changes the routes.
func TestContainerChangeRunsRoutes(t *testing.T) {
	p := newPlaced(w1, w2)
	p.route(t, "a", "tcp:1", "net/g1")
	p.route(t, "b", "tcp:2", "net/g1")
	p.route(t, "c", "tcp:3", "net/g1")
	p.service(t, "web", "edge", "tcp:8443")
	p.connect(t, "web", "web", "web", "")
	runs := 0
	p.src.OnChange(func() { runs++ })
	for _, c := range []struct {
		node, image string
		want        int
	}{{"workload/*", "a", 1}, {"workload/*", "b", 1}, {"workload/*", "c", 1}, {"workload/g1", "c", 2}} {
		gen := p.src.Generation()
		p.container(t, "web", c.node, "pod", c.image, "tcp:8443")
		if runs != c.want || p.src.Generation() <= gen {
			t.Errorf("%v: %d runs, generation %d after %d", c, runs, p.src.Generation(), gen)
		}
	}
}

// The routers get a push for a container change only when it changes the ACLs.
func TestContainerChangePushesACL(t *testing.T) {
	p := newPlaced(w1)
	pushes := 0
	p.acl.OnChange(func() { pushes++ })
	want := func(what string, n int) {
		t.Helper()
		if pushes != n {
			t.Errorf("%s: %d pushes, want %d", what, pushes, n)
		}
		pushes = 0
	}
	p.container(t, "web", "workload/*", "pod", "a", "tcp:8443")
	want("no connector names it", 0)
	p.service(t, "web", "edge", "tcp:8443")
	want("service", 1)
	p.connect(t, "web", "web", "web", "")
	want("connected", 1)
	p.container(t, "web", "workload/*", "pod", "b", "tcp:8443")
	want("another image", 0)
	gen := p.acl.Generation()
	p.container(t, "web", "workload/*", "pod", "b", "tcp:9000")
	want("port lost", 1)
	if p.acl.Generation() <= gen {
		t.Error("the container change did not move the generation")
	}
	p.container(t, "web", "workload/*", "pod", "b", "tcp:8443")
	want("port back", 1)
}

// Apply takes one of node and container, and connects only a declared pod-network
// container that has every port of the service; cutting always works.
func TestConnectorApplyContainer(t *testing.T) {
	p := newPlaced(w1)
	con := &connector.Service{Handlers: p.con, Services: p.svc, Placement: p.src.Placement}
	apply := func(name, node, ctr, state string) error {
		_, err := con.Apply(context.Background(), &pbaccess.ResourceConnectorActionApplyArgsDTO{Name: name, Service: "web", Node: node, Container: ctr, State: state})
		return err
	}
	p.service(t, "web", "edge", "tcp:8443", "udp:4433")
	p.container(t, "web", "workload/*", "pod", "a", "tcp:8443", "udp:4433")
	p.container(t, "half", "workload/g3", "pod", "a", "tcp:8443")
	p.container(t, "host", "workload/*", "host", "a")
	errContains(t, apply("x", "", "", ""), "one of node and container")
	errContains(t, apply("x", "net/g1", "web", ""), "one of node and container")
	errContains(t, apply("x", "", "nope", ""), "not declared")
	errContains(t, apply("x", "", "half", ""), "does not declare port udp:4433")
	errContains(t, apply("x", "", "host", ""), "not on the pod network")
	if err := apply("x", "", "nope", "cut"); err != nil {
		t.Errorf("cut: %v", err)
	}
	if err := apply("web", "", "web", ""); err != nil {
		t.Fatal(err)
	}
	if err := apply("web", "", "web", ""); err != nil {
		t.Errorf("applied again: %v", err)
	}
	errContains(t, apply("web2", "", "web", ""), "already has container")
	if err := apply("g1", "net/g1", "", ""); err != nil {
		t.Errorf("a node beside the container: %v", err)
	}

	// A second container with the port, on the same node or not.
	p.container(t, "green", "workload/g2", "pod", "a", "tcp:8443", "udp:4433")
	if err := apply("green", "", "green", ""); err != nil {
		t.Errorf("no node in common: %v", err)
	}
	p.nodes = []string{w1, w2}
	errContains(t, apply("green", "", "green", ""), "tcp:8443 is also declared by web on "+w2)
	if err := apply("green", "", "green", "cut"); err != nil {
		t.Errorf("cut: %v", err)
	}
	_, problems := netservice.Routes(nil, p.svc.Desired(), p.con.Desired(), p.src.Placement())
	if !strings.Contains(strings.Join(problems, "\n"), `udp:4433: container "web": the port is also declared by green on `+w2) {
		t.Errorf("problems = %q", problems)
	}

	// The service cannot get a port its connected container lacks.
	svc := &netservice.Service{Handlers: p.svc, Connectors: p.con, Placement: p.src.Placement}
	set := func(ports ...string) error {
		_, err := svc.Apply(context.Background(), &pbaccess.ResourceNetServiceActionApplyArgsDTO{Name: "web", AclName: "edge", Ports: ports})
		return err
	}
	errContains(t, set("tcp:8443", "tcp:9000"), "does not declare port tcp:9000")
	if err := set("tcp:8443"); err != nil {
		t.Error(err)
	}
}

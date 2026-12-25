package main

import (
	"context"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/dpbroker"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/reconcile"
	"github.com/on-keyday/kscale/service/connector"
	"github.com/on-keyday/kscale/service/l4route"
	"github.com/on-keyday/kscale/service/netservice"
	"github.com/on-keyday/kscale/service/openport"
	"github.com/on-keyday/kscale/service/stats"
	"github.com/on-keyday/kscale/service/vip"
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

// The applies of the resources that share the l4lbs' port table see each other's ports, and
// one waits for another.
func TestSharePortTable(t *testing.T) {
	ctx := t.Context()
	s, cache := newDesiredStores(), stats.NewCache()
	acls := &openport.Service{Handlers: s.openPort}
	routes := &l4route.Service{Handlers: s.l4Route, Broker: dpbroker.New(), Cache: cache}
	services := &netservice.Service{Handlers: s.netService, Connectors: s.connector, L4Routes: s.l4Route, OpenPorts: s.openPort}
	connectors := &connector.Service{Handlers: s.connector, Services: s.netService}
	vips := &vip.Handlers{Store: s.vip}
	sharePortTable(s, acls, routes, services, connectors, vips)

	open := func(name string, ports ...string) error {
		_, err := acls.Apply(ctx, &pbaccess.ResourceOpenPortActionApplyArgsDTO{AclName: name, Ports: ports})
		return err
	}
	route := func(name, port string) error {
		_, err := routes.Apply(ctx, &pbaccess.ResourceL4RouteActionApplyArgsDTO{Name: name, Port: port, Node: "net/g1"})
		return err
	}
	service := func(name, port string) error {
		_, err := services.Apply(ctx, &pbaccess.ResourceNetServiceActionApplyArgsDTO{Name: name, AclName: "edge", Ports: []string{port}})
		return err
	}
	filter := func(vip string) error {
		_, err := vips.Apply(ctx, &pbaccess.ResourceVipActionApplyArgsDTO{Vip: vip, PortFilter: true})
		return err
	}
	connect := func() error {
		_, err := connectors.Apply(ctx, &pbaccess.ResourceConnectorActionApplyArgsDTO{Name: "web", Service: "web", Node: "net/g1"})
		return err
	}
	var many []string
	for i := range l4route.MaxRoutes - 2 {
		many = append(many, fmt.Sprintf("tcp:%d", 1000+i))
	}
	for what, err := range map[string]error{"route": route("r", "tcp:8443"), "service": service("web", "tcp:9000")} {
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	if err := route("r2", "tcp:9000"); err == nil || !strings.Contains(err.Error(), "already routed") {
		t.Errorf("a route on the net_service's port: %v", err)
	}
	full := func(what string, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "at most") {
			t.Errorf("%s: err = %v, want a refusal", what, err)
		}
	}
	if err := open("many", append([]string{"tcp:999"}, many...)...); err != nil {
		t.Fatal(err)
	}
	full("filter", filter("192.0.2.10"))
	if err := open("many", many...); err != nil {
		t.Fatal(err)
	}
	if err := filter("192.0.2.10"); err != nil {
		t.Fatal(err)
	}
	full("open_port", open("more", "tcp:9002"))
	full("l4_route", route("r2", "tcp:9002"))
	full("net_service", service("web2", "tcp:9002"))

	// While one of them holds the lock, none of the applies goes on.
	applies := map[string]func() error{
		"open_port":   func() error { return open("many", many...) },
		"l4_route":    func() error { return route("r", "tcp:8443") },
		"net_service": func() error { return service("web", "tcp:9000") },
		"connector":   connect,
		"vip":         func() error { return filter("192.0.2.10") },
	}
	done := make(chan string, len(applies))
	acls.Lock.Lock()
	for what, apply := range applies {
		go func() {
			if err := apply(); err != nil {
				t.Errorf("%s: %v", what, err)
			}
			done <- what
		}()
	}
	select {
	case what := <-done:
		t.Errorf("%s apply does not take the lock", what)
	case <-time.After(200 * time.Millisecond):
	}
	acls.Lock.Unlock()
	for range applies {
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("an apply does not end")
		}
	}
}

package l4route_test

import (
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/on-keyday/kscale/dpbroker"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
	"github.com/on-keyday/kscale/service/l4route"
	"github.com/on-keyday/kscale/service/netservice"
	"github.com/on-keyday/kscale/service/openport"
	"github.com/on-keyday/kscale/service/vip"
)

type noStats struct{}

func (noStats) Get(string) *pbstat.StatBatch { return nil }

func tcpPorts(from, n int) []string {
	var out []string
	for i := range n {
		out = append(out, fmt.Sprintf("tcp:%d", from+i))
	}
	return out
}

// TestPortTableApplies: l4_route, net_service, open_port and vip each refuse, before it is
// stored, what would take the ports of all of them past what the l4lbs hold. The open_ports
// count only while a vip has port_filter on, and a port that is also routed counts once.
func TestPortTableApplies(t *testing.T) {
	ctx := t.Context()
	routes, services, acls, vips := l4route.New(), netservice.New(), openport.New(), vip.NewStore()
	table := func() l4route.PortTable {
		return l4route.PortTable{Routes: append(netservice.Claims(services.Desired()), routes.Desired()...), ACLs: acls.Desired(), Filtered: vips.Filtered()}
	}
	route := func(name, port string) error {
		s := &l4route.Service{Handlers: routes, Broker: dpbroker.New(), Cache: noStats{}, Table: table,
			Claimed: func() []*pbaccess.ResourceL4RouteActionGetResponseDTO { return netservice.Claims(services.Desired()) }, Logger: slog.New(slog.DiscardHandler)}
		_, err := s.Apply(ctx, &pbaccess.ResourceL4RouteActionApplyArgsDTO{Name: name, Port: port, Node: "net/g1", AllowSources: []string{"203.0.113.0/24"}})
		if err != nil && strings.Contains(err.Error(), "stored, but not programmed yet") {
			err = nil // no node is connected
		}
		return err
	}
	service := func(name string, ports ...string) error {
		_, err := (&netservice.Service{Handlers: services, L4Routes: routes, Table: table}).Apply(ctx, &pbaccess.ResourceNetServiceActionApplyArgsDTO{Name: name, AclName: "edge", Ports: ports})
		return err
	}
	open := func(name string, ports ...string) error {
		s := &openport.Service{Handlers: acls, CheckTable: func(after []*pbaccess.ResourceOpenPortActionGetResponseDTO) error {
			before := table()
			next := before
			next.ACLs = after
			return next.Check(before)
		}}
		_, err := s.Apply(ctx, &pbaccess.ResourceOpenPortActionApplyArgsDTO{AclName: name, Ports: ports})
		return err
	}
	filter := func(on bool) error {
		h := &vip.Handlers{Store: vips, CheckTable: func() error {
			before := table()
			next := before
			next.Filtered = true
			return next.Check(before)
		}}
		_, err := h.Apply(ctx, &pbaccess.ResourceVipActionApplyArgsDTO{Vip: "192.0.2.10", PortFilter: on})
		return err
	}
	ok := func(what string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	refused := func(what string, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("at most %d", l4route.MaxRoutes)) {
			t.Fatalf("%s: err = %v, want a refusal", what, err)
		}
	}

	ok("route", route("r", "tcp:8443"))
	ok("service", service("web", "tcp:9000"))
	// Not filtered: any number of open ports.
	ok("many open ports", open("acl", tcpPorts(1000, 200)...))
	refused("filter over 202 ports", filter(true))
	if vips.Filtered() || len(vips.Desired()) != 0 {
		t.Fatal("the refused vip was stored")
	}
	// Exactly full: 126 of open_port's own, and the two routed ones, one of them listed too.
	full := append(tcpPorts(1000, l4route.MaxRoutes-2), "tcp:8443", "tcp:8443@203.0.113.5", "icmp:echo")
	ok("full", open("acl", full...))
	ok("filter", filter(true))

	refused("route", route("r2", "tcp:8444"))
	refused("service", service("web2", "tcp:9001"))
	refused("open port", open("acl2", "tcp:9002"))
	if len(routes.Desired()) != 1 || len(services.Desired()) != 1 || len(acls.Desired()) != 1 {
		t.Fatal("a refused declaration was stored")
	}
	ok("a port that is open already", route("r2", "tcp:1000"))
	ok("the same again", open("acl", full...))
	ok("filter off", filter(false))
	ok("route without the filter", route("r3", "tcp:8445"))
}

// TestPortTablePastLimit: past the limit (stored by a control plane that did not check), a
// change that adds no port is let through, another is not.
func TestPortTablePastLimit(t *testing.T) {
	table := func(from, n int) l4route.PortTable {
		return l4route.PortTable{Filtered: true, ACLs: []*pbaccess.ResourceOpenPortActionGetResponseDTO{{AclName: "a", Ports: tcpPorts(from, n)}}}
	}
	over := table(1000, l4route.MaxRoutes+10)
	for _, n := range []int{10, 9} {
		if err := table(1000, l4route.MaxRoutes+n).Check(over); err != nil {
			t.Fatal(err)
		}
	}
	if err := table(999, l4route.MaxRoutes+10).Check(over); err == nil {
		t.Fatal("a new port past the limit is let through")
	}
}

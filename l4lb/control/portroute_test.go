package control

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"syscall"
	"testing"

	"github.com/on-keyday/kscale/dataplane"
	"github.com/on-keyday/kscale/l4lb/l4lbdrv"
	"github.com/on-keyday/kscale/stat"
)

type routeDriver struct {
	StubDriver
	got      [][]l4lbdrv.PortRoute
	policies []l4lbdrv.SourcePolicy // of the last update
	err      error
}

func (d *routeDriver) UpdatePortRoutes(r []l4lbdrv.PortRoute, p []l4lbdrv.SourcePolicy) error {
	d.got, d.policies = append(d.got, r), p
	return d.err
}

// TestSetPortRoutesStagedThenApplied: a push before StartDataplane is staged in
// the dynamic config (which the driver is built from); after start it is applied
// to the live driver. A malformed route is refused either way.
func TestSetPortRoutesStagedThenApplied(t *testing.T) {
	d := &routeDriver{StubDriver: StubDriver{logger: slog.New(slog.NewTextHandler(io.Discard, nil))}}
	var builtWith []l4lbdrv.PortRoute
	c := New(&l4lbdrv.FixedConfig{}, func(_ *l4lbdrv.FixedConfig, dyn *l4lbdrv.DynamicConfig, _ Driver) (Driver, error) {
		builtWith = dyn.PortRoutes
		return d, nil
	}, nil)
	dest := stat.DestEntry{IPAddr: netip.MustParseAddr("198.51.100.9"), HardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, 9}}
	routes := []dataplane.PortRoute{{Proto: "tcp", Port: 8443, Dest: dest}, {Proto: "udp", Port: 9443, Dest: dest}}

	if err := c.SetPortRoutes(routes, nil); err != nil {
		t.Fatal(err)
	}
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(builtWith) != 2 || builtWith[0].Proto != syscall.IPPROTO_TCP || builtWith[1].Proto != syscall.IPPROTO_UDP || builtWith[1].Port != 9443 {
		t.Fatalf("driver built with %+v", builtWith)
	}
	if err := c.SetPortRoutes(routes[:1], nil); err != nil {
		t.Fatal(err)
	}
	if len(d.got) != 1 || len(d.got[0]) != 1 {
		t.Fatalf("live updates = %+v", d.got)
	}
	// A pool: one (proto, port) to two nodes.
	dest2 := stat.DestEntry{IPAddr: netip.MustParseAddr("198.51.100.10"), HardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, 10}}
	if err := c.SetPortRoutes([]dataplane.PortRoute{routes[0], {Proto: "tcp", Port: 8443, Dest: dest2}}, nil); err != nil {
		t.Fatalf("pool refused: %v", err)
	}
	if len(d.got) != 2 || len(d.got[1]) != 2 {
		t.Fatalf("live updates = %+v", d.got)
	}
	for _, bad := range [][]dataplane.PortRoute{
		{{Proto: "icmp", Port: 1, Dest: dest}},
		{{Proto: "tcp", Port: 8443, Dest: stat.DestEntry{IPAddr: netip.MustParseAddr("2001:db8::9"), HardwareAddr: dest.HardwareAddr}}},
		{routes[0], routes[0]},
	} {
		if err := c.SetPortRoutes(bad, nil); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
	if len(d.got) != 2 {
		t.Fatalf("a refused set reached the driver: %+v", d.got)
	}
}

// TestSetPortRoutesSourcePolicies: the policies are staged with the routes, so the
// driver is built with them; a later set replaces both; a bad policy is refused and
// changes nothing.
func TestSetPortRoutesSourcePolicies(t *testing.T) {
	d := &routeDriver{}
	var built []l4lbdrv.SourcePolicy
	c := New(&l4lbdrv.FixedConfig{}, func(_ *l4lbdrv.FixedConfig, dyn *l4lbdrv.DynamicConfig, _ Driver) (Driver, error) {
		built = dyn.SourcePolicies
		return d, nil
	}, nil)
	net4 := []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	policy := []dataplane.SourcePolicy{{Proto: "udp", Port: 9443, Allow: net4}}
	if err := c.SetPortRoutes(nil, policy); err != nil {
		t.Fatal(err)
	}
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(built) != 1 || built[0].Proto != syscall.IPPROTO_UDP || built[0].Port != 9443 || len(built[0].Allow) != 1 {
		t.Fatalf("driver built with %v", built)
	}
	policy[0].Allow, policy[0].Deny = nil, net4
	if err := c.SetPortRoutes(nil, policy); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []dataplane.SourcePolicy{{Proto: "icmp", Port: 1, Deny: net4}, {Proto: "tcp", Deny: net4}} {
		if err := c.SetPortRoutes(nil, []dataplane.SourcePolicy{bad}); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
	if len(d.got) != 1 || len(d.policies) != 1 || len(d.policies[0].Allow) != 0 || len(d.policies[0].Deny) != 1 {
		t.Fatalf("%d live updates, policies %v", len(d.got), d.policies)
	}
	// The agent's checkpoint tells a withheld route from a refused set by this error.
	d.err = l4lbdrv.ErrSourcePolicyUnsupported
	if err := c.SetPortRoutes(nil, policy); !errors.Is(err, dataplane.ErrSourcePolicyWithheld) {
		t.Fatalf("an object without source policies: %v", err)
	}
}

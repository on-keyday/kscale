package control

import (
	"cmp"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/on-keyday/kscale/dataplane"
	"github.com/on-keyday/kscale/l4lb/l4lbdrv"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	"github.com/on-keyday/kscale/stat"
)

type filterDriver struct {
	StubDriver
	got []*l4lbdrv.PortFilter
	err error
}

func (d *filterDriver) UpdatePortFilter(f *l4lbdrv.PortFilter) error {
	d.got = append(d.got, f)
	return d.err
}

// TestSetPortFilterStagedThenApplied: a push before StartDataplane is staged in
// the dynamic config the driver is built from (and a rebuilt driver gets it
// too); after start it goes to the live driver. A set the l4lb cannot hold is
// refused and changes nothing; the driver's "object predates the filter" error
// reaches the caller with the set kept staged.
func TestSetPortFilterStagedThenApplied(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	d := &filterDriver{StubDriver: StubDriver{logger: logger}}
	var builtWith []*l4lbdrv.PortFilter
	c := New(&l4lbdrv.FixedConfig{}, func(_ *l4lbdrv.FixedConfig, dyn *l4lbdrv.DynamicConfig, _ Driver) (Driver, error) {
		builtWith = append(builtWith, dyn.PortFilter)
		return d, nil
	}, logger)
	vip4, vip6 := netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("2001:db8::10")
	set := []dataplane.PortFilterVIP{
		{VIP: vip4, Ports: []dataplane.PortFilterPort{{Proto: "tcp", Port: 443}, {Proto: "udp", Port: 443}}},
		{VIP: vip6},
	}
	if err := c.SetPortFilter(set); err != nil {
		t.Fatal(err)
	}
	if len(d.got) != 0 {
		t.Fatal("a push before start reached the driver")
	}
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	f := builtWith[0]
	if f == nil || len(f.VIPs) != 2 || f.VIPs[0].VIP != vip4 || len(f.VIPs[0].Allow) != 2 ||
		f.VIPs[0].Allow[1] != (l4lbdrv.PortFilterPort{Proto: syscall.IPPROTO_UDP, Port: 443}) || len(f.VIPs[1].Allow) != 0 {
		t.Fatalf("driver built with %v", f)
	}
	if err := c.SetPortFilter(set[1:]); err != nil {
		t.Fatal(err)
	}
	if len(d.got) != 1 || len(d.got[0].VIPs) != 1 || d.got[0].VIPs[0].VIP != vip6 {
		t.Fatalf("live pushes = %v", d.got)
	}
	// A rebuilt driver (another balancer object) is built with the live set.
	c.loaded = objectIdentity{bin: "different"}
	if err := c.SetBalancerObject("", "", ""); err != nil {
		t.Fatal(err)
	}
	if last := builtWith[len(builtWith)-1]; last == nil || len(last.VIPs) != 1 || last.VIPs[0].VIP != vip6 {
		t.Fatalf("rebuilt driver built with %v", last)
	}
	for _, bad := range [][]dataplane.PortFilterVIP{
		{{VIP: vip4, Ports: []dataplane.PortFilterPort{{Proto: "icmp", Port: 1}}}},
		{{VIP: vip4, Ports: []dataplane.PortFilterPort{{Proto: "tcp", Port: 0}}}},
		{{VIP: vip4}, {VIP: vip4}},
		{{}},
	} {
		if err := c.SetPortFilter(bad); err == nil {
			t.Fatalf("SetPortFilter(%v) accepted", bad)
		}
	}
	if len(d.got) != 1 {
		t.Fatalf("a refused set reached the driver: %v", d.got)
	}
	d.err = l4lbdrv.ErrPortFilterUnsupported
	if err := c.SetPortFilter(set); !errors.Is(err, l4lbdrv.ErrPortFilterUnsupported) {
		t.Fatalf("unsupported object: %v", err)
	}
	if got := c.dyn.PortFilter; got == nil || len(got.VIPs) != 2 {
		t.Fatalf("the set is not kept for the next object: %v", got)
	}
}

// TestPortTableLimitRefusedBeforeStored: routes and allowed ports share one
// table; a route or filter set that would overflow it together with the other
// is refused, before start and after, and none of the ports it adds is stored, so the stored config
// (which the running driver programs on every later sync) stays programmable.
func TestPortTableLimitRefusedBeforeStored(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	d := &filterDriver{StubDriver: StubDriver{logger: logger}}
	c := New(&l4lbdrv.FixedConfig{}, func(*l4lbdrv.FixedConfig, *l4lbdrv.DynamicConfig, Driver) (Driver, error) { return d, nil }, logger)
	vip4 := netip.MustParseAddr("192.0.2.10")
	ports := func(n, from int) []dataplane.PortFilterPort {
		var ps []dataplane.PortFilterPort
		for i := 0; i < n; i++ {
			ps = append(ps, dataplane.PortFilterPort{Proto: "tcp", Port: uint16(from + i)})
		}
		return ps
	}
	routes := func(n, from int) []dataplane.PortRoute {
		var rs []dataplane.PortRoute
		for i := 0; i < n; i++ {
			rs = append(rs, dataplane.PortRoute{Proto: "tcp", Port: uint16(from + i),
				Dest: stat.DestEntry{IPAddr: netip.MustParseAddr("198.51.100.20"), HardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, 1}}})
		}
		return rs
	}
	half := l4lbdrv.PORT_ROUTE_MAP_SIZE / 2
	check := func(stage string) {
		t.Helper()
		if err := c.SetPortFilter([]dataplane.PortFilterVIP{{VIP: vip4, Ports: ports(60, 5000)}}); err != nil {
			t.Fatalf("%s: filter: %v", stage, err)
		}
		if err := c.SetPortRoutes(routes(half-60+1, 1000), nil); err == nil {
			t.Fatalf("%s: routes overflowing the table with the filter accepted", stage)
		}
		if n := len(c.dyn.PortRoutes); n > half-60 {
			t.Fatalf("%s: the refused routes were stored (%d)", stage, n)
		}
		if err := c.SetPortRoutes(routes(half-60, 1000), nil); err != nil {
			t.Fatalf("%s: routes filling the table: %v", stage, err)
		}
		if err := c.SetPortFilter([]dataplane.PortFilterVIP{{VIP: vip4, Ports: ports(61, 5000)}}); err == nil {
			t.Fatalf("%s: a filter overflowing the table with the routes accepted", stage)
		}
		if f := c.dyn.PortFilter; f == nil || len(f.VIPs[0].Allow) != 60 {
			t.Fatalf("%s: the refused filter was stored: %v", stage, f)
		}
		if err := c.SetPortRoutes(nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	check("before start")
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	check("after start")
}

// TestPortTableSwap: the routes and the filter both change to other ports, so many that
// neither new set fits beside the other old one. Whichever is pushed first is refused, but
// gives up the ports it no longer has; the other then fits, and the first one when it is
// pushed again. The checkpoint has what is in force at each step.
//
// With a balancer object that predates source policies and the filter, the driver refuses
// the part that is taken too; it is stored for the next object, so the checkpoint has it.
func TestPortTableSwap(t *testing.T) {
	vip4, vip6 := "192.0.2.10", "2001:db8::10"
	const n = l4lbdrv.PORT_ROUTE_MAP_SIZE/2 - 10
	// One of the ports that stay has a source policy.
	routes := func(from int) *pb.DataplaneServiceSetFilteredPortRoutesRequest {
		req := &pb.DataplaneServiceSetFilteredPortRoutesRequest{Policies: []*pb.PortSourcePolicy{{Proto: "tcp", Port: 1000 + n - 1, Allow: []string{"203.0.113.0/24"}}}}
		for i := range n {
			req.Routes = append(req.Routes, &pb.PortRoute{Proto: "tcp", Port: uint32(from + i), Dest: &pb.Destination{IpAddr: "198.51.100.20", HardwareAddr: []byte{2, 0, 0, 0, 0, 1}}})
		}
		return req
	}
	filter := func(from int, vips ...string) *pb.DataplaneServiceSetPortFilterRequest {
		req := &pb.DataplaneServiceSetPortFilterRequest{}
		for _, v := range vips {
			f := &pb.PortFilterVip{Vip: v}
			for i := range n {
				f.Ports = append(f.Ports, &pb.PortFilterPort{Proto: "tcp", Port: uint32(from + i)})
			}
			req.Vips = append(req.Vips, f)
		}
		return req
	}
	const shared = 5 // the ports that stay
	for _, tc := range []struct{ routesFirst, oldObject bool }{{true, false}, {false, false}, {true, true}, {false, true}} {
		routesFirst := tc.routesFirst
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		cfg := dataplane.Config{App: "l4lb", DataDir: t.TempDir(), Restore: dataplane.RestoreConfig{After: time.Hour}}
		c := New(&l4lbdrv.FixedConfig{}, func(*l4lbdrv.FixedConfig, *l4lbdrv.DynamicConfig, Driver) (Driver, error) {
			return &objectDriver{StubDriver: StubDriver{logger: quietLogger()}, old: tc.oldObject}, nil
		}, quietLogger())
		cfg.Hooks = c
		s := dataplane.NewDetached(ctx, cfg, quietLogger())
		s.Connect()
		setRoutes := func(from int) error { _, err := s.SetFilteredPortRoutes(ctx, routes(from)); return err }
		setFilter := func(from int, vips ...string) error {
			_, err := s.SetPortFilter(ctx, filter(from, vips...))
			return err
		}
		// inForce is how many routes and allowed ports a new process gets from the checkpoint,
		// and checks that they are what this one has.
		inForce := func() (nr, nf int) {
			t.Helper()
			var dyn l4lbdrv.DynamicConfig
			again := New(&l4lbdrv.FixedConfig{}, func(_ *l4lbdrv.FixedConfig, d *l4lbdrv.DynamicConfig, _ Driver) (Driver, error) {
				dyn = *d
				return &StubDriver{logger: quietLogger()}, nil
			}, quietLogger())
			cfg := cfg
			cfg.Hooks = again
			p := dataplane.NewDetached(ctx, cfg, quietLogger())
			p.Connect()
			if _, err := p.StartDataplane(ctx, nil); err != nil {
				t.Fatal(err)
			}
			if len(c.dyn.SourcePolicies) != 1 || !reflect.DeepEqual(dyn.SourcePolicies, c.dyn.SourcePolicies) {
				t.Fatalf("routes first %v: source policies %v, in the checkpoint %v", routesFirst, c.dyn.SourcePolicies, dyn.SourcePolicies)
			}
			// The checkpoint has the ports with a source policy last; one port has one route here.
			byPort := func(rs []l4lbdrv.PortRoute) []l4lbdrv.PortRoute {
				return slices.SortedFunc(slices.Values(rs), func(a, b l4lbdrv.PortRoute) int { return cmp.Compare(a.Port, b.Port) })
			}
			if got, want := byPort(dyn.PortRoutes), byPort(c.dyn.PortRoutes); !reflect.DeepEqual(got, want) {
				t.Fatalf("%+v: routes %v in the checkpoint, %v in force", tc, got, want)
			}
			if !reflect.DeepEqual(dyn.PortFilter, c.dyn.PortFilter) {
				t.Fatalf("%+v: filter %v in the checkpoint, %v in force", tc, dyn.PortFilter, c.dyn.PortFilter)
			}
			for _, v := range dyn.PortFilter.VIPs {
				nf += len(v.Allow)
			}
			return len(dyn.PortRoutes), nf
		}
		must(t, setRoutes(1000))
		must(t, setFilter(1000, vip4))
		_, err := s.StartDataplane(ctx, nil)
		must(t, err)
		next := 1000 + n - shared
		// The IPv6 VIP is filtered from now on.
		push := []func() error{func() error { return setRoutes(next) }, func() error { return setFilter(next, vip4, vip6) }}
		want := [2]int{shared, n}
		if !routesFirst {
			push[0], push[1] = push[1], push[0]
			want = [2]int{n, shared} // vip6 is not filtered yet: that would close its ports
		}
		if err := push[0](); err == nil {
			t.Fatalf("routes first %v: a set that does not fit was taken", routesFirst)
		}
		if nr, nf := inForce(); nr != want[0] || nf != want[1] {
			t.Fatalf("%+v: %d routes and %d allowed ports after the first push, want %v", tc, nr, nf, want)
		}
		if tc.oldObject {
			continue // every push of a filter is an error there
		}
		must(t, push[1]())
		must(t, push[0]())
		if nr, nf := inForce(); nr != n || nf != 2*n {
			t.Fatalf("routes first %v: %d routes and %d allowed ports in the end", routesFirst, nr, nf)
		}
	}
}

// objectDriver runs a balancer object; an old one predates source policies and the filter.
type objectDriver struct {
	StubDriver
	old bool
}

func (d *objectDriver) UpdatePortRoutes(_ []l4lbdrv.PortRoute, policies []l4lbdrv.SourcePolicy) error {
	if d.old && len(policies) > 0 {
		return l4lbdrv.ErrSourcePolicyUnsupported
	}
	return nil
}

func (d *objectDriver) UpdatePortFilter(*l4lbdrv.PortFilter) error {
	if d.old {
		return l4lbdrv.ErrPortFilterUnsupported
	}
	return nil
}

// TestPortTableFirstPushNotTakenInPart: a set that does not fit is refused whole while the
// l4lb was sent none of its kind: an empty one in its place would count as pushed, and the
// one in the checkpoint would not be restored any more.
func TestPortTableFirstPushNotTakenInPart(t *testing.T) {
	const half = l4lbdrv.PORT_ROUTE_MAP_SIZE / 2
	var routes []dataplane.PortRoute
	var ports []dataplane.PortFilterPort
	for i := range half {
		routes = append(routes, dataplane.PortRoute{Proto: "tcp", Port: uint16(1000 + i),
			Dest: stat.DestEntry{IPAddr: netip.MustParseAddr("198.51.100.20"), HardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, 1}}})
		ports = append(ports, dataplane.PortFilterPort{Proto: "tcp", Port: uint16(1001 + i)})
	}
	filter := []dataplane.PortFilterVIP{{VIP: netip.MustParseAddr("192.0.2.10"), Ports: ports}}
	for _, routesFirst := range []bool{true, false} {
		c := New(&l4lbdrv.FixedConfig{}, nil, quietLogger())
		first, second := func() error { return c.SetPortRoutes(routes, nil) }, func() error { return c.SetPortFilter(filter) }
		if !routesFirst {
			first, second = second, first
		}
		must(t, first())
		var full *dataplane.PortTableFullError
		if err := second(); err == nil || errors.As(err, &full) {
			t.Errorf("routes first %v: err = %v, want a refusal of the whole set", routesFirst, err)
		}
		if routesFirst && c.dyn.PortFilter != nil || !routesFirst && c.dyn.PortRoutes != nil {
			t.Errorf("routes first %v: a part of the second set was stored", routesFirst)
		}
	}
}

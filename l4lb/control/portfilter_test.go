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
// is refused before it is stored, before start and after, so the stored config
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

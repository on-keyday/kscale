package control

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"testing"

	"github.com/on-keyday/kscale/l4lb/l4lbdrv"
)

// statDriver is a stub driver that also exposes the eBPF stat surface.
type statDriver struct {
	StubDriver
	syn    *l4lbdrv.SrcIPCounts
	synErr error
}

func (d *statDriver) GetCounters() (*l4lbdrv.StatCounters, error) {
	return &l4lbdrv.StatCounters{}, nil
}

func (d *statDriver) GetSrcIPCounters() (*l4lbdrv.SrcIPCounts, error) {
	return &l4lbdrv.SrcIPCounts{Map: map[netip.Addr]map[l4lbdrv.ProtocolNumber]map[uint16]uint64{
		netip.MustParseAddr("203.0.113.7"): {l4lbdrv.ProtocolNumber_Tcp: {443: 10}},
	}, Sum: 10}, nil
}

func (d *statDriver) GetSrcIPSynCounters() (*l4lbdrv.SrcIPCounts, error) {
	return d.syn, d.synErr
}

func (d *statDriver) GetPacketSizeCounters([]uint32) (*l4lbdrv.PacketSizeDist, error) {
	return &l4lbdrv.PacketSizeDist{}, nil
}

func (d *statDriver) GetISNLsbDistribution([]uint8) (*l4lbdrv.ISNLeastSignificantByteMap, error) {
	return &l4lbdrv.ISNLeastSignificantByteMap{}, nil
}

func (d *statDriver) PortFilterDrops() (uint64, uint64, error) { return 3, 4, nil }

func (d *statDriver) FragNeededCounts() (uint64, uint64, error) { return 5, 6, nil }

func sampleWith(t *testing.T, d *statDriver) (src, syn *l4lbdrv.SrcIPCounts, ok bool) {
	t.Helper()
	d.StubDriver = StubDriver{logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	c := New(&l4lbdrv.FixedConfig{}, func(*l4lbdrv.FixedConfig, *l4lbdrv.DynamicConfig, Driver) (Driver, error) {
		return d, nil
	}, nil)
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	p := c.sampleL4lbStatLocked()
	c.mu.Unlock()
	if p == nil {
		return nil, nil, false
	}
	src, err := l4lbdrv.SrcIPCountFromBytes(p.SrcIps)
	if err != nil {
		t.Fatal(err)
	}
	syn, err = l4lbdrv.SrcIPCountFromBytes(p.SrcSynIps)
	if err != nil {
		t.Fatal(err)
	}
	return src, syn, true
}

// An lb.o built before SYN counting must not cost the other l4lb stats.
func TestSampleWithoutSynMapKeepsOtherStats(t *testing.T) {
	src, syn, ok := sampleWith(t, &statDriver{synErr: l4lbdrv.ErrNoSynCounters})
	if !ok {
		t.Fatal("sample dropped because the object has no SYN map")
	}
	if src.Sum != 10 {
		t.Fatalf("source counts = %+v", src)
	}
	if len(syn.Map) != 0 {
		t.Fatalf("SYN counts without a SYN map = %+v", syn)
	}
}

func TestSampleCarriesSynCounts(t *testing.T) {
	want := &l4lbdrv.SrcIPCounts{Map: map[netip.Addr]map[l4lbdrv.ProtocolNumber]map[uint16]uint64{
		netip.MustParseAddr("198.51.100.3"): {l4lbdrv.ProtocolNumber_Tcp: {22: 4}},
	}, Sum: 4}
	_, syn, ok := sampleWith(t, &statDriver{syn: want})
	if !ok {
		t.Fatal("sample dropped")
	}
	if got := syn.Map[netip.MustParseAddr("198.51.100.3")][l4lbdrv.ProtocolNumber_Tcp][22]; got != 4 {
		t.Fatalf("SYN count = %d, want 4 (%+v)", got, syn)
	}
}

func TestSampleDroppedOnSynReadFailure(t *testing.T) {
	if _, _, ok := sampleWith(t, &statDriver{synErr: errors.New("map read failed")}); ok {
		t.Fatal("a real SYN map read failure must drop the sample like the other maps do")
	}
}

// The port filter's drop count (both protocols) and the frag needed counts ride
// on the L4Lb stat.
func TestSampleCarriesDatapathCounts(t *testing.T) {
	d := &statDriver{syn: &l4lbdrv.SrcIPCounts{}}
	d.StubDriver = StubDriver{logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	c := New(&l4lbdrv.FixedConfig{}, func(*l4lbdrv.FixedConfig, *l4lbdrv.DynamicConfig, Driver) (Driver, error) {
		return d, nil
	}, nil)
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	p := c.sampleL4lbStatLocked()
	c.mu.Unlock()
	if p == nil || p.PortFilterDropTotal != 7 {
		t.Fatalf("sample = %+v, want port_filter_drop_total 7", p)
	}
	if p.FragNeededForwardTotal != 5 || p.FragNeededDropTotal != 6 {
		t.Fatalf("sample = %+v, want frag_needed_forward_total 5 and frag_needed_drop_total 6", p)
	}
}

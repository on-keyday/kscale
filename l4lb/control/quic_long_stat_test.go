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

// quicStatDriver is statDriver plus the QUIC long header counters.
type quicStatDriver struct {
	statDriver
	quic    *l4lbdrv.QUICLongCounts
	quicErr error
}

func (d *quicStatDriver) GetQUICLongCounters() (*l4lbdrv.QUICLongCounts, error) {
	return d.quic, d.quicErr
}

// sampleQUICLong samples drv (a *statDriver or a *quicStatDriver) and returns
// the QUIC long header counts of the stat report.
func sampleQUICLong(t *testing.T, drv Driver) (q *l4lbdrv.QUICLongCounts, ok bool) {
	t.Helper()
	c := New(&l4lbdrv.FixedConfig{}, func(*l4lbdrv.FixedConfig, *l4lbdrv.DynamicConfig, Driver) (Driver, error) {
		return drv, nil
	}, nil)
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	p := c.sampleL4lbStatLocked()
	c.mu.Unlock()
	if p == nil {
		return nil, false
	}
	if src, err := l4lbdrv.SrcIPCountFromBytes(p.SrcIps); err != nil || src.Sum != 10 {
		t.Fatalf("source counts = %+v, %v", src, err)
	}
	q, err := l4lbdrv.QUICLongCountFromBytes(p.QuicLongHeaders)
	if err != nil {
		t.Fatal(err)
	}
	return q, true
}

func quietStub() StubDriver {
	return StubDriver{logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

func TestSampleCarriesQUICLongCounts(t *testing.T) {
	h := l4lbdrv.QUICLongHeader{Src: netip.MustParseAddr("198.51.100.3"), DestPort: 443, Version: 1, FirstBits: 0xc0, DCIDLen: 8, SCIDLen: 5}
	d := &quicStatDriver{quic: &l4lbdrv.QUICLongCounts{Map: map[l4lbdrv.QUICLongHeader]uint64{h: 4}, Sum: 4}}
	d.syn = &l4lbdrv.SrcIPCounts{}
	d.StubDriver = quietStub()
	q, ok := sampleQUICLong(t, d)
	if !ok {
		t.Fatal("sample dropped")
	}
	if q.Map[h] != 4 || len(q.Map) != 1 {
		t.Fatalf("QUIC long header counts = %v", q)
	}
}

// An lb.o built before the counter, or a driver that has no such counters at
// all, must not cost the other l4lb stats.
func TestSampleWithoutQUICLongCountersKeepsOtherStats(t *testing.T) {
	d := &quicStatDriver{quicErr: l4lbdrv.ErrNoQUICLongCounters}
	d.syn = &l4lbdrv.SrcIPCounts{}
	d.StubDriver = quietStub()
	q, ok := sampleQUICLong(t, d)
	if !ok {
		t.Fatal("sample dropped because the object has no QUIC long header map")
	}
	if len(q.Map) != 0 {
		t.Fatalf("counts without the map = %v", q)
	}

	plain := &statDriver{syn: &l4lbdrv.SrcIPCounts{}}
	plain.StubDriver = quietStub()
	q, ok = sampleQUICLong(t, plain)
	if !ok {
		t.Fatal("sample dropped because the driver has no QUIC long header counters")
	}
	if len(q.Map) != 0 {
		t.Fatalf("counts from a driver without them = %v", q)
	}
}

func TestSampleDroppedOnQUICLongReadFailure(t *testing.T) {
	d := &quicStatDriver{quicErr: errors.New("map read failed")}
	d.syn = &l4lbdrv.SrcIPCounts{}
	d.StubDriver = quietStub()
	if _, ok := sampleQUICLong(t, d); ok {
		t.Fatal("a real map read failure must drop the sample like the other maps do")
	}
}

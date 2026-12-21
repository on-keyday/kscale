package reqlog

import (
	"net/netip"
	"testing"
	"time"
)

func quicLongRecs(t *testing.T, rs []Record) map[QUICLongKey]uint64 {
	t.Helper()
	out := map[QUICLongKey]uint64{}
	ids := map[string]bool{}
	for _, r := range rs {
		q := r.QUICLong
		if r.Kind != KindQUICLong || q == nil || r.Proto != "udp" || r.Node != "s3" || ids[r.ID] {
			t.Fatalf("record %+v (quic_long %+v)", r, q)
		}
		ids[r.ID] = true
		k := QUICLongKey{Src: netip.MustParseAddr(r.SrcIP), Port: uint16(q.Port), Version: q.Version,
			FixedBit: q.FixedBit, LongType: uint8(q.LongType), DCIDLen: uint8(q.DCIDLen), SCIDLen: -1}
		if q.SCIDLen != nil {
			k.SCIDLen = int16(*q.SCIDLen)
		}
		out[k] += q.Packets
	}
	return out
}

func sameQUICLong(got, want map[QUICLongKey]uint64) bool {
	if len(got) != len(want) {
		return false
	}
	for k, n := range want {
		if got[k] != n {
			return false
		}
	}
	return true
}

// The first sample only sets the baseline; later ones return what each public
// source's counters grew by since the last committed sample, one record per
// (source, port, header fields). A counter that went down counts from zero; an
// uncommitted sample is counted again.
func TestQUICLongSamplerRecordsDeltas(t *testing.T) {
	s := NewQUICLongSampler("s3")
	t0 := time.Date(2026, 12, 22, 4, 0, 0, 0, time.UTC)
	src := netip.MustParseAddr("203.0.113.9")
	v1 := QUICLongKey{Src: src, Port: 443, Version: 1, FixedBit: true, DCIDLen: 8, SCIDLen: 5}
	grease := QUICLongKey{Src: src, Port: 443, Version: 0x1a2a3a4a, DCIDLen: 20, SCIDLen: -1}
	private := QUICLongKey{Src: netip.MustParseAddr("10.0.0.5"), Port: 443, Version: 1, FixedBit: true, DCIDLen: 8, SCIDLen: 0}
	v6 := QUICLongKey{Src: netip.MustParseAddr("2001:db8:c1::"), Port: 443, Version: 0x6b3343cf, FixedBit: true, LongType: 1, DCIDLen: 255, SCIDLen: 255}

	recs, commit := s.Deltas(t0, QUICLongCounts{v1: 500, private: 9000})
	if len(recs) != 0 {
		t.Fatalf("baseline sample returned %d records", len(recs))
	}
	commit()

	recs, commit = s.Deltas(t0.Add(time.Minute), QUICLongCounts{v1: 530, grease: 7, private: 9500, v6: 2})
	want := map[QUICLongKey]uint64{v1: 30, grease: 7, v6: 2}
	if got := quicLongRecs(t, recs); !sameQUICLong(got, want) {
		t.Fatalf("records %v, want %v", got, want)
	}
	for _, r := range recs {
		if !r.TS.Equal(t0.Add(time.Minute)) {
			t.Fatalf("ts %v", r.TS)
		}
	}

	// Not committed (the insert failed): the next sample counts it again, with
	// what came since.
	recs, commit = s.Deltas(t0.Add(2*time.Minute), QUICLongCounts{v1: 540, grease: 7, private: 9500, v6: 2})
	want = map[QUICLongKey]uint64{v1: 40, grease: 7, v6: 2}
	if got := quicLongRecs(t, recs); !sameQUICLong(got, want) {
		t.Fatalf("after an uncommitted sample: %v, want %v", got, want)
	}
	commit()

	// Unchanged counters give no record; a counter that went down (evicted and
	// recreated, or the program reloaded) counts from zero; a node that exports
	// nothing gives nothing and keeps sampling.
	recs, commit = s.Deltas(t0.Add(3*time.Minute), QUICLongCounts{v1: 3, grease: 7})
	want = map[QUICLongKey]uint64{v1: 3}
	if got := quicLongRecs(t, recs); !sameQUICLong(got, want) {
		t.Fatalf("after a reset: %v, want %v", got, want)
	}
	commit()
	recs, commit = s.Deltas(t0.Add(4*time.Minute), QUICLongCounts{})
	if len(recs) != 0 {
		t.Fatalf("empty sample returned %d records", len(recs))
	}
	commit()
	recs, _ = s.Deltas(t0.Add(5*time.Minute), QUICLongCounts{grease: 4})
	want = map[QUICLongKey]uint64{grease: 4}
	if got := quicLongRecs(t, recs); !sameQUICLong(got, want) {
		t.Fatalf("after an empty sample: %v, want %v", got, want)
	}
}

// An IPv4-mapped source is the IPv4 source.
func TestQUICLongSamplerUnmapsSource(t *testing.T) {
	s := NewQUICLongSampler("s3")
	k := QUICLongKey{Src: netip.MustParseAddr("::ffff:203.0.113.9"), Port: 443, Version: 1, SCIDLen: -1}
	_, commit := s.Deltas(time.Now(), QUICLongCounts{})
	commit()
	recs, _ := s.Deltas(time.Now(), QUICLongCounts{k: 2})
	if len(recs) != 1 || recs[0].SrcIP != "203.0.113.9" || recs[0].QUICLong.SCIDLen != nil {
		t.Fatalf("records %+v", recs)
	}
}

// A sample that misses a counter (the l4lb's read of its LRU map was
// incomplete) does not lose the counter's baseline: when it is back, only its
// growth is recorded, not its whole cumulative value.
func TestQUICLongSamplerKeepsBaselineOfMissingCounter(t *testing.T) {
	s := NewQUICLongSampler("s3")
	t0 := time.Date(2026, 12, 22, 4, 0, 0, 0, time.UTC)
	a := QUICLongKey{Src: netip.MustParseAddr("203.0.113.9"), Port: 443, Version: 1, SCIDLen: 5}
	b := QUICLongKey{Src: netip.MustParseAddr("198.51.100.4"), Port: 443, Version: 1, SCIDLen: 5}
	_, commit := s.Deltas(t0, QUICLongCounts{a: 1000000, b: 10})
	commit()
	recs, commit := s.Deltas(t0.Add(time.Minute), QUICLongCounts{b: 11}) // a missed
	if got := quicLongRecs(t, recs); !sameQUICLong(got, map[QUICLongKey]uint64{b: 1}) {
		t.Fatalf("sample without a: %v", got)
	}
	commit()
	recs, _ = s.Deltas(t0.Add(2*time.Minute), QUICLongCounts{a: 1000005, b: 11})
	if got := quicLongRecs(t, recs); !sameQUICLong(got, map[QUICLongKey]uint64{a: 5}) {
		t.Fatalf("a is back: %v, want its growth of 5", got)
	}
}

package reqlog

import (
	"net/netip"
	"testing"
	"time"
)

func counts(entries ...any) PacketCounts {
	c := PacketCounts{}
	for i := 0; i < len(entries); i += 4 {
		ip := netip.MustParseAddr(entries[i].(string))
		proto, port, n := entries[i+1].(string), uint16(entries[i+2].(int)), uint64(entries[i+3].(int))
		if c[ip] == nil {
			c[ip] = map[string]map[uint16]uint64{}
		}
		if c[ip][proto] == nil {
			c[ip][proto] = map[uint16]uint64{}
		}
		c[ip][proto][port] = n
	}
	return c
}

func packetRecs(rs []Record) map[string]uint64 {
	out := map[string]uint64{}
	for _, r := range rs {
		if r.Kind == KindPackets && r.Packets != nil {
			out[r.SrcIP+"/"+r.Packets.Protocol+"/"+itoa(r.Packets.Port)] += r.Packets.Packets
		}
	}
	return out
}

func itoa(n int) string { return netip.AddrPortFrom(netip.IPv4Unspecified(), uint16(n)).String()[8:] }

// The first sample only sets the baseline (the counters run since the eBPF
// program loaded, maybe weeks); later samples return what each public source
// sent since the last committed sample. Private sources are the lab's own traffic.
func TestPacketSamplerRecordsDeltas(t *testing.T) {
	ps := NewPacketSampler("s3")
	t0 := time.Date(2026, 12, 3, 4, 0, 0, 0, time.UTC)

	recs, commit := ps.Deltas(t0, counts("203.0.113.9", "Tcp", 8890, 500, "10.0.0.5", "Tcp", 22, 9000), nil)
	if len(recs) != 0 {
		t.Fatalf("baseline sample returned %d records", len(recs))
	}
	commit()
	recs, commit = ps.Deltas(t0.Add(time.Minute), counts(
		"203.0.113.9", "Tcp", 8890, 530, // +30
		"198.51.100.4", "Udp", 8890, 7, // new source: +7
		"10.0.0.5", "Tcp", 22, 9500, // private: never recorded
		"100.64.0.1", "Tcp", 8890, 40, // CGNAT: private too
	), nil)
	got := packetRecs(recs)
	want := map[string]uint64{"203.0.113.9/Tcp/8890": 30, "198.51.100.4/Udp/8890": 7}
	if len(got) != len(want) || got["203.0.113.9/Tcp/8890"] != 30 || got["198.51.100.4/Udp/8890"] != 7 {
		t.Fatalf("records %v, want %v", got, want)
	}
	commit()
	// Unchanged counters give nothing; a counter that went down (LRU evicted and
	// recreated) counts from zero again.
	recs, commit = ps.Deltas(t0.Add(2*time.Minute), counts("203.0.113.9", "Tcp", 8890, 530, "198.51.100.4", "Udp", 8890, 3), nil)
	if len(recs) != 1 || recs[0].SrcIP != "198.51.100.4" || recs[0].Packets.Packets != 3 || recs[0].TS != t0.Add(2*time.Minute) ||
		recs[0].ID == "" || recs[0].Node != "s3" || recs[0].Kind != KindPackets {
		t.Fatalf("third sample: %+v", recs)
	}
	commit()
}

// A sample whose records were not stored (no commit) is not lost: the next
// sample's delta still counts from the last committed baseline.
func TestPacketSamplerUncommittedIsCountedAgain(t *testing.T) {
	ps := NewPacketSampler("s3")
	t0 := time.Date(2026, 12, 3, 4, 0, 0, 0, time.UTC)
	_, commit := ps.Deltas(t0, counts("203.0.113.9", "Tcp", 8890, 100), nil)
	commit()
	recs, _ := ps.Deltas(t0.Add(time.Minute), counts("203.0.113.9", "Tcp", 8890, 110), nil) // DB down: not committed
	if packetRecs(recs)["203.0.113.9/Tcp/8890"] != 10 {
		t.Fatalf("%v", packetRecs(recs))
	}
	recs, _ = ps.Deltas(t0.Add(2*time.Minute), counts("203.0.113.9", "Tcp", 8890, 125), nil)
	if got := packetRecs(recs)["203.0.113.9/Tcp/8890"]; got != 25 {
		t.Fatalf("after a lost interval: %d, want 25 (110-100 not stored + 15)", got)
	}
}

// Pure SYN counts (SYN set, ACK clear: a connection being opened, or a scan)
// ride on the packets record of the same source/protocol/port as a delta of
// their own. A node whose XDP object has no SYN counter gives nil (unknown),
// which is not the same as 0 (counted, none seen).
func TestPacketSamplerSynDeltas(t *testing.T) {
	ps := NewPacketSampler("s3")
	t0 := time.Date(2026, 12, 3, 4, 0, 0, 0, time.UTC)
	_, commit := ps.Deltas(t0, counts("203.0.113.9", "Tcp", 22, 100), counts("203.0.113.9", "Tcp", 22, 40))
	commit()
	recs, commit := ps.Deltas(t0.Add(time.Minute),
		counts("203.0.113.9", "Tcp", 22, 130, "198.51.100.4", "Tcp", 443, 12),
		counts("203.0.113.9", "Tcp", 22, 65))
	syn := map[string]*uint64{}
	for _, r := range recs {
		syn[r.SrcIP] = r.Packets.Syn
	}
	if len(recs) != 2 || syn["203.0.113.9"] == nil || *syn["203.0.113.9"] != 25 {
		t.Fatalf("SYN delta for a scanning source: %+v", recs)
	}
	if syn["198.51.100.4"] == nil || *syn["198.51.100.4"] != 0 {
		t.Fatalf("source with packets but no SYN counter entry must read 0 SYNs: %+v", syn["198.51.100.4"])
	}
	commit()

	recs, _ = ps.Deltas(t0.Add(2*time.Minute), counts("203.0.113.9", "Tcp", 22, 140), nil)
	if len(recs) != 1 || recs[0].Packets.Syn != nil {
		t.Fatalf("without SYN counters the count must be unknown (nil): %+v", recs)
	}
}

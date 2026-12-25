package l4lbdrv

import (
	"bytes"
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func block(p string, expires time.Time) SourceBlock {
	return SourceBlock{Prefix: netip.MustParsePrefix(p), Expires: expires}
}

func TestValidateSourceBlocks(t *testing.T) {
	exp := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	ok := []SourceBlock{
		block("203.0.113.0/24", exp),
		block("198.51.100.7/32", exp),
		block("203.0.0.0/23", exp), // 203.0.0.0-203.0.1.255: beside 203.0.113.0/24
		block("2001:db8:bad::/48", exp),
		block("2001:db8::1/128", exp),
	}
	if err := ValidateSourceBlocks(ok); err != nil {
		t.Fatalf("valid set refused: %v", err)
	}
	for name, tc := range map[string]struct {
		set  []SourceBlock
		want string
	}{
		"v4 too wide":       {[]SourceBlock{block("203.0.0.0/15", exp)}, "/16 or narrower"},
		"v6 too wide":       {[]SourceBlock{block("2001:db8::/31", exp)}, "/32 or narrower"},
		"v4-mapped range":   {[]SourceBlock{block("::/32", exp)}, "IPv4-mapped"},
		"no expiry":         {[]SourceBlock{block("203.0.113.0/24", time.Time{})}, "no expiry"},
		"twice":             {[]SourceBlock{block("203.0.113.0/24", exp), block("203.0.113.9/24", exp)}, "twice"},
		"twice via mapping": {[]SourceBlock{block("203.0.113.7/32", exp), block("::ffff:203.0.113.7/128", exp)}, "twice"},
		"overlap v4":        {[]SourceBlock{block("203.0.113.7/32", exp), block("203.0.0.0/16", exp)}, "overlaps"},
		"overlap v6":        {[]SourceBlock{block("2001:db8::/32", exp), block("2001:db8:bad::/48", exp)}, "overlaps"},
		"invalid":           {[]SourceBlock{{Expires: exp}}, "invalid"},
	} {
		err := ValidateSourceBlocks(tc.set)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
	many := make([]SourceBlock, SOURCE_BLOCK_MAP_SIZE+1)
	for i := range many {
		many[i] = SourceBlock{Prefix: netip.PrefixFrom(netip.AddrFrom4([4]byte{203, 0, byte(i >> 8), byte(i)}), 32), Expires: exp}
	}
	if err := ValidateSourceBlocks(many[:SOURCE_BLOCK_MAP_SIZE]); err != nil {
		t.Fatalf("a full map refused: %v", err)
	}
	if err := ValidateSourceBlocks(many); err == nil {
		t.Fatal("one past the map size accepted")
	}
}

// The trie key is struct source_block_key: prefixlen in host order, then the
// address; IPv4 v4-mapped with 96 added to the length.
func TestSourceBlockKey(t *testing.T) {
	k := sourceBlockKey(NormalizeSourcePrefix(netip.MustParsePrefix("203.0.113.0/24")))
	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.NativeEndian, k); err != nil {
		t.Fatal(err)
	}
	want := make([]byte, 20)
	binary.NativeEndian.PutUint32(want, 120)
	copy(want[4:], []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 203, 0, 113, 0})
	if !bytes.Equal(buf.Bytes(), want) {
		t.Fatalf("key = %x, want %x", buf.Bytes(), want)
	}
	k6 := sourceBlockKey(netip.MustParsePrefix("2001:db8:bad::/48"))
	if k6.Prefixlen != 48 || netip.AddrFrom16(k6.Addr) != netip.MustParseAddr("2001:db8:bad::") {
		t.Fatalf("v6 key = %+v", k6)
	}
	if got := NormalizeSourcePrefix(netip.MustParsePrefix("::ffff:203.0.113.77/120")); got.String() != "203.0.113.0/24" {
		t.Fatalf("normalize = %v", got)
	}
}

func TestMonoDeadline(t *testing.T) {
	wall := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	if d, ok := monoDeadline(wall.Add(90*time.Second), wall, 5_000); !ok || d != 5_000+uint64(90*time.Second) {
		t.Fatalf("deadline = %d, %v", d, ok)
	}
	// The cap itself is whole: an expiry exactly SourceBlockMaxLifetime ahead is
	// programmed as it is.
	if d, ok := monoDeadline(wall.Add(SourceBlockMaxLifetime), wall, 5_000); !ok || d != 5_000+uint64(SourceBlockMaxLifetime) {
		t.Fatalf("deadline at the cap = %d, %v", d, ok)
	}
	// An expiry far further ahead — what a node whose wall clock reads years in
	// the past computes from its checkpoint's stored expiry — is cut to the cap,
	// not programmed as a block lasting years.
	if d, ok := monoDeadline(wall.AddDate(1, 0, 0), wall, 5_000); !ok || d != 5_000+uint64(SourceBlockMaxLifetime) {
		t.Fatalf("deadline a year ahead = %d, want the cap %d", d, 5_000+uint64(SourceBlockMaxLifetime))
	}
	for _, e := range []time.Time{wall, wall.Add(-time.Second)} {
		if _, ok := monoDeadline(e, wall, 5_000); ok {
			t.Fatalf("expiry %v at %v is live", e, wall)
		}
	}
}

// TestL4LBSourceBlock runs the real XDP program (BPF_PROG_RUN): a VIP-bound
// packet from a declared prefix (IPv4 and IPv6, any protocol) is dropped and
// counted against its entry; the same source to a non-VIP address (the node's
// own traffic) and other sources behave as before; an entry stops dropping at
// its expiry even while it is still in the map, and the driver's next sync
// removes it; a slot keeps its count across an expiry change and a new entry
// starts from zero. Gated like TestL4LB.
func TestL4LBSourceBlock(t *testing.T) {
	if os.Getenv("KSCALE_BPF_TEST") != "1" {
		t.Skip("set KSCALE_BPF_TEST=1 on a BPF/XDP-capable host (needs CAP_BPF/CAP_SYS_ADMIN + `make -C l4lb/c`)")
	}
	vip4 := netip.MustParseAddr("192.0.2.10")
	vip6 := netip.MustParseAddr("2001:db8::10")
	nonVIP := netip.MustParseAddr("192.0.2.99") // stands for the node's own address: any non-VIP destination
	lbMAC := net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0xfe}
	backend := DestinationEntry{IPAddr: netip.MustParseAddr("192.168.0.10"), HardwareAddr: net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0x10}}
	cfg := &DynamicConfig{
		VIP: vip4, VIPv6: vip6, MTU: 1500, SharedKey: []byte("0123456789abcdef"),
		Dests: []DestinationEntry{{IPAddr: netip.MustParseAddr("192.168.0.254"), HardwareAddr: lbMAC}, backend},
	}
	lb, err := New(slog.Default(), &FixedConfig{BinPath: "../c/lb.o", CryptoBin: "../c/init_crypto.o", EBPFPinDir: "/sys/fs/bpf/"}, cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer lb.Close()
	if err := lb.bindings.ResetStatCounters(); err != nil {
		t.Fatal(err)
	}

	ser := func(t *testing.T, ls ...gopacket.SerializableLayer) []byte {
		t.Helper()
		buf := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ls...); err != nil {
			t.Fatalf("serialize: %v", err)
		}
		return buf.Bytes()
	}
	eth := func(typ layers.EthernetType) *layers.Ethernet {
		return &layers.Ethernet{SrcMAC: net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0xff}, DstMAC: lbMAC, EthernetType: typ}
	}
	v4 := func(src, dst string, proto layers.IPProtocol) *layers.IPv4 {
		return &layers.IPv4{SrcIP: netip.MustParseAddr(src).AsSlice(), DstIP: netip.MustParseAddr(dst).AsSlice(), Version: 4, TTL: 64, Protocol: proto}
	}
	tcp4 := func(t *testing.T, src, dst string) []byte {
		ip := v4(src, dst, layers.IPProtocolTCP)
		tcp := &layers.TCP{SrcPort: 40000, DstPort: 443, SYN: true, Seq: 1}
		tcp.SetNetworkLayerForChecksum(ip)
		return ser(t, eth(layers.EthernetTypeIPv4), ip, tcp)
	}
	udp4 := func(t *testing.T, src, dst string) []byte {
		ip := v4(src, dst, layers.IPProtocolUDP)
		udp := &layers.UDP{SrcPort: 40000, DstPort: 443}
		udp.SetNetworkLayerForChecksum(ip)
		return ser(t, eth(layers.EthernetTypeIPv4), ip, udp, gopacket.Payload([]byte("hello")))
	}
	icmp4 := func(t *testing.T, src, dst string) []byte {
		return ser(t, eth(layers.EthernetTypeIPv4), v4(src, dst, layers.IPProtocolICMPv4),
			&layers.ICMPv4{TypeCode: layers.CreateICMPv4TypeCode(layers.ICMPv4TypeEchoRequest, 0), Id: 1, Seq: 1})
	}
	tcp6 := func(t *testing.T, src, dst string) []byte {
		ip := &layers.IPv6{SrcIP: netip.MustParseAddr(src).AsSlice(), DstIP: netip.MustParseAddr(dst).AsSlice(), Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolTCP}
		tcp := &layers.TCP{SrcPort: 40000, DstPort: 443, SYN: true, Seq: 1}
		tcp.SetNetworkLayerForChecksum(ip)
		return ser(t, eth(layers.EthernetTypeIPv6), ip, tcp)
	}
	expect := func(t *testing.T, name string, pkt []byte, want uint32) {
		t.Helper()
		ret, _, err := lb.bindings.LBMain.Test(pkt)
		if err != nil {
			t.Fatalf("%s: Test: %v", name, err)
		}
		if ret != want {
			t.Fatalf("%s: verdict %s, want %s", name, XdpRetValToString(ret), XdpRetValToString(want))
		}
	}
	drops := func(t *testing.T) map[string]uint64 {
		t.Helper()
		m, err := lb.SourceBlockDrops()
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]uint64{}
		for p, n := range m {
			out[p.String()] = n
		}
		return out
	}
	entries := func(t *testing.T) int {
		t.Helper()
		var k SourceBlockKey
		var v SourceBlockValue
		n := 0
		it := lb.bindings.SourceBlockMap.Iterate()
		for it.Next(&k, &v) {
			n++
		}
		if err := it.Err(); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// Before any block: the reference verdicts.
	expect(t, "tcp to the VIP, no block", tcp4(t, "203.0.113.5", vip4.String()), XDP_TX)
	expect(t, "tcp6 to the VIP, no block", tcp6(t, "2001:db8:bad::1", vip6.String()), XDP_TX)

	hour := time.Now().Add(time.Hour)
	if err := lb.UpdateSourceBlocks([]SourceBlock{
		block("203.0.113.0/24", hour),
		block("2001:db8:bad::/48", hour),
		block("198.51.100.7/32", hour),
	}); err != nil {
		t.Fatalf("UpdateSourceBlocks: %v", err)
	}
	if n := entries(t); n != 3 {
		t.Fatalf("source_block_map has %d entries, want 3", n)
	}

	expect(t, "tcp from a blocked /24", tcp4(t, "203.0.113.5", vip4.String()), XDP_DROP)
	expect(t, "udp from a blocked /24", udp4(t, "203.0.113.200", vip4.String()), XDP_DROP)
	expect(t, "icmp echo from a blocked /24", icmp4(t, "203.0.113.5", vip4.String()), XDP_DROP)
	expect(t, "tcp from a blocked /24 to a non-VIP address (as the node's own)", tcp4(t, "203.0.113.5", nonVIP.String()), XDP_PASS)
	expect(t, "tcp from just outside the /24", tcp4(t, "203.0.112.255", vip4.String()), XDP_TX)
	expect(t, "tcp from a blocked /32", tcp4(t, "198.51.100.7", vip4.String()), XDP_DROP)
	expect(t, "tcp from the /32's neighbour", tcp4(t, "198.51.100.8", vip4.String()), XDP_TX)
	expect(t, "tcp6 from a blocked /48", tcp6(t, "2001:db8:bad:ffff::1", vip6.String()), XDP_DROP)
	expect(t, "tcp6 from outside the /48", tcp6(t, "2001:db8:bae::1", vip6.String()), XDP_TX)
	expect(t, "tcp6 from a blocked /48 to another address", tcp6(t, "2001:db8:bad::1", "2001:db8::99"), XDP_PASS)

	want := map[string]uint64{"203.0.113.0/24": 3, "2001:db8:bad::/48": 1, "198.51.100.7/32": 1}
	if got := drops(t); !equalCounts(got, want) {
		t.Fatalf("drops = %v, want %v", got, want)
	}
	c, err := lb.bindings.ReadStatCountersAggregate()
	if err != nil {
		t.Fatal(err)
	}
	if c.SrcBlockDropTotal != 5 {
		t.Fatalf("SrcBlockDropTotal = %d, want 5", c.SrcBlockDropTotal)
	}
	// A dropped source is still in the per-source view.
	src, _, err := lb.bindings.ReadSrcIPCounters()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := src[netip.MustParseAddr("203.0.113.5")]; !ok {
		t.Fatal("the dropped source is missing from src_ip_counters_map")
	}

	// Expiry: the /32 gets a deadline a moment ahead. Past it, XDP lets the
	// source through although the entry is still in the map (nothing has synced
	// since); the next sync removes it.
	soon := time.Now().Add(300 * time.Millisecond)
	if err := lb.UpdateSourceBlocks([]SourceBlock{
		block("203.0.113.0/24", hour.Add(time.Hour)), // expiry changed: keeps its slot and count
		block("2001:db8:bad::/48", hour),
		block("198.51.100.7/32", soon),
	}); err != nil {
		t.Fatal(err)
	}
	expect(t, "tcp from the /32 before its expiry", tcp4(t, "198.51.100.7", vip4.String()), XDP_DROP)
	time.Sleep(time.Until(soon) + 100*time.Millisecond)
	if n := entries(t); n != 3 {
		t.Fatalf("source_block_map has %d entries before the resync, want 3", n)
	}
	expect(t, "tcp from the /32 after its expiry", tcp4(t, "198.51.100.7", vip4.String()), XDP_TX)
	if err := lb.UpdateSourceBlocks(lb.cfg.SourceBlocks); err != nil { // the next push of the same set
		t.Fatal(err)
	}
	if n := entries(t); n != 2 {
		t.Fatalf("source_block_map has %d entries after the resync, want 2", n)
	}
	want = map[string]uint64{"203.0.113.0/24": 3, "2001:db8:bad::/48": 1}
	if got := drops(t); !equalCounts(got, want) {
		t.Fatalf("drops after the expiry = %v, want %v", got, want)
	}

	// The wall clock is set: nothing to do before, new deadlines after.
	if done, err := lb.ResyncSourceBlocks(); done || err != nil {
		t.Fatalf("resync with the clock as it was: %v, %v", done, err)
	}
	realClock := sourceBlockClock
	defer func() { sourceBlockClock = realClock }()
	sourceBlockClock = func() (time.Time, uint64) { w, m := realClock(); return w.Add(90 * time.Minute), m }
	if done, err := lb.ResyncSourceBlocks(); !done || err != nil {
		t.Fatalf("resync with the clock 90 minutes ahead: %v, %v", done, err)
	}
	expect(t, "tcp6 from the /48, ended by the clock now", tcp6(t, "2001:db8:bad::1", vip6.String()), XDP_TX)
	if n := entries(t); n != 1 { // the /24, which lasts longer
		t.Fatalf("source_block_map has %d entries, want 1", n)
	}
	sourceBlockClock = realClock
	if done, err := lb.ResyncSourceBlocks(); !done || err != nil {
		t.Fatalf("resync with the clock put right: %v, %v", done, err)
	}
	expect(t, "tcp6 from the /48, back in force", tcp6(t, "2001:db8:bad::1", vip6.String()), XDP_DROP)
	want = map[string]uint64{"203.0.113.0/24": 3, "2001:db8:bad::/48": 1} // the /48's is a new count
	if got := drops(t); !equalCounts(got, want) {
		t.Fatalf("drops after the clock was put right = %v, want %v", got, want)
	}

	// A new entry takes the freed slot with its count zeroed.
	if err := lb.UpdateSourceBlocks([]SourceBlock{
		block("203.0.113.0/24", hour),
		block("2001:db8:bad::/48", hour),
		block("192.0.2.128/25", hour),
	}); err != nil {
		t.Fatal(err)
	}
	want = map[string]uint64{"203.0.113.0/24": 3, "2001:db8:bad::/48": 1, "192.0.2.128/25": 0}
	if got := drops(t); !equalCounts(got, want) {
		t.Fatalf("drops after a new entry = %v, want %v", got, want)
	}
	expect(t, "tcp from the new /25", tcp4(t, "192.0.2.200", vip4.String()), XDP_DROP)
	if got := drops(t)["192.0.2.128/25"]; got != 1 {
		t.Fatalf("new entry count = %d, want 1", got)
	}

	// An entry already past its expiry is not programmed.
	if err := lb.UpdateSourceBlocks([]SourceBlock{block("203.0.113.0/24", time.Now().Add(-time.Second))}); err != nil {
		t.Fatal(err)
	}
	if n := entries(t); n != 0 {
		t.Fatalf("source_block_map has %d entries, want 0", n)
	}
	expect(t, "tcp from the /24 once its entry is gone", tcp4(t, "203.0.113.5", vip4.String()), XDP_TX)
	expect(t, "tcp6 once every entry is gone", tcp6(t, "2001:db8:bad::1", vip6.String()), XDP_TX)
}

func equalCounts(a, b map[string]uint64) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range b {
		if got, ok := a[k]; !ok || got != v {
			return false
		}
	}
	return true
}

// fakeMap is a source_block_map (or its counts) whose writes of some keys fail.
type fakeMap struct {
	m   map[any]any
	bad map[any]bool
	max int // 0: no limit; when full, no Put at all, as LPM tries of some kernels
}

var errFakeMap = errors.New("no")

func (f *fakeMap) Put(k, v any) error {
	if f.bad[k] {
		return errFakeMap
	}
	if f.max > 0 && len(f.m) >= f.max {
		return syscall.ENOSPC
	}
	f.m[k] = v
	return nil
}

func (f *fakeMap) Delete(k any) error {
	if f.bad[k] {
		return errFakeMap
	}
	delete(f.m, k)
	return nil
}

// A write that fails keeps neither the entries after it out nor the stale ones in, and
// the next round completes the set.
func TestSourceBlockSyncGoesOnPastAnError(t *testing.T) {
	wall, mono := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), uint64(1_000)
	key := func(p string) SourceBlockKey { return sourceBlockKey(netip.MustParsePrefix(p)) }
	exp := wall.Add(time.Hour)
	m := &fakeMap{m: map[any]any{}, bad: map[any]bool{}}
	counts := &fakeMap{m: map[any]any{}}
	var s sourceBlockSlots
	if err := s.sync([]SourceBlock{block("192.0.2.1/32", exp), block("192.0.2.2/32", exp)}, m, counts, 1, wall, mono); err != nil || s.needsSync(wall, mono) {
		t.Fatalf("first sync: %v", err)
	}
	next := []SourceBlock{block("198.51.100.1/32", exp), block("198.51.100.2/32", exp), block("203.0.113.0/24", exp)}
	m.bad[key("192.0.2.1/32")], m.bad[key("198.51.100.1/32")] = true, true
	err := s.sync(next, m, counts, 1, wall, mono)
	if !errors.Is(err, errFakeMap) || !strings.Contains(err.Error(), "1 more") {
		t.Fatalf("sync with two failures: %v", err)
	}
	has := func(want ...string) {
		t.Helper()
		slots := map[uint32]bool{}
		for _, p := range want {
			v, ok := m.m[key(p)].(SourceBlockValue)
			if !ok || slots[v.Index] {
				t.Errorf("%s: programmed %v, slot %d (taken: %v)", p, ok, v.Index, slots[v.Index])
			}
			slots[v.Index] = true
		}
		if len(m.m) != len(want) {
			t.Errorf("%d entries, want %d", len(m.m), len(want))
		}
	}
	has("192.0.2.1/32", "198.51.100.2/32", "203.0.113.0/24")
	if !s.needsSync(wall, mono) {
		t.Fatal("nothing left to do after a failure")
	}
	clear(m.bad)
	if err := s.sync(next, m, counts, 1, wall, mono); err != nil || s.needsSync(wall, mono) {
		t.Fatalf("the round after: %v", err)
	}
	has("198.51.100.1/32", "198.51.100.2/32", "203.0.113.0/24")
}

// A full map takes new deadlines, and an entry keeps its slot.
func TestSourceBlockSyncOfAFullMap(t *testing.T) {
	wall, mono := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), uint64(1_000)
	m, counts := &fakeMap{m: map[any]any{}, max: 2}, &fakeMap{m: map[any]any{}}
	set := []SourceBlock{block("192.0.2.1/32", wall.Add(time.Hour)), block("192.0.2.2/32", wall.Add(time.Hour))}
	var s sourceBlockSlots
	for _, d := range []time.Duration{0, 10 * time.Minute} {
		if err := s.sync(set, m, counts, 1, wall.Add(d), mono); err != nil {
			t.Fatal(err)
		}
		for i, b := range set {
			want := SourceBlockValue{ExpiresMonoNs: mono + uint64(time.Hour-d), Index: uint32(i)}
			if got := m.m[sourceBlockKey(b.Prefix)]; got != want {
				t.Errorf("clock %v ahead: %s: %+v, want %+v", d, b.Prefix, got, want)
			}
		}
	}
}

// A sync is due once the wall clock moved against the monotonic one, not as both go on.
func TestSourceBlockNeedsSync(t *testing.T) {
	wall, mono := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), uint64(1_000)
	var s sourceBlockSlots
	m, counts := &fakeMap{m: map[any]any{}}, &fakeMap{m: map[any]any{}}
	exp := wall.Add(time.Hour)
	set := []SourceBlock{block("203.0.113.0/24", exp)}
	// Restored with the clock a year behind: cut to the longest lifetime.
	behind := wall.AddDate(-1, 0, 0)
	if err := s.sync(set, m, counts, 1, behind, mono); err != nil {
		t.Fatal(err)
	}
	day := uint64(24 * time.Hour)
	if s.needsSync(behind.Add(24*time.Hour+time.Millisecond), mono+day) {
		t.Error("due although only time passed")
	}
	if !s.needsSync(wall, mono) || !s.needsSync(behind.Add(-time.Hour), mono) {
		t.Error("not due although the clock was set")
	}
	if err := s.sync(set, m, counts, 1, wall, mono); err != nil {
		t.Fatal(err)
	}
	if v := m.m[sourceBlockKey(set[0].Prefix)].(SourceBlockValue); v.ExpiresMonoNs != mono+uint64(time.Hour) {
		t.Errorf("deadline %d after the clock was set, want an hour ahead", v.ExpiresMonoNs)
	}
}

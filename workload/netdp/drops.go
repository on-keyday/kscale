package netdp

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/cilium/ebpf"
)

// The maps of the packets the datapath dropped (netdp.c, "what was dropped").
const (
	mapDrops  = "netdp_drops"
	mapDropsN = "netdp_drops_n"
)

// dropsPerIf is DROPS_PER_IF: the entries an interface may hold in netdp_drops.
const dropsPerIf = 128

// dropKeep is how long an entry stays after its last packet.
const dropKeep = time.Hour

// dropKey and dropVal mirror struct drop_key and struct drop_val.
type dropKey struct {
	Src, Dst [16]byte
	Ifindex  uint32
	DPort    [2]byte
	Proto    uint8
	Reason   uint8
}

type dropVal struct {
	First    uint64
	Last     uint64
	Packets  uint64
	SPort    [2]byte
	TCPFlags uint8
	Pad      [5]byte
}

// vethPod is whose a host veth is, and since when this agent knows (ktime).
type vethPod struct {
	Name  string
	Since uint64
}

// Drop is the packets dropped for one reason, of one endpoint, with one source,
// destination, protocol and destination port.
type Drop struct {
	// Endpoint is the pod that sent them or, on the NIC and the WireGuard device,
	// the one they were for ("": not known, such as a pod that was gone when
	// this agent started, or whose address another pod has since).
	Endpoint string
	// Reason is the name of the counter the packets are in (counterNames), or
	// "reason_<n>" for one of a newer object.
	Reason string
	// Src and Dst are invalid when the packet had no IP header to read.
	Src, Dst netip.Addr
	Proto    uint8
	// SrcPort and TCPFlags are the last packet's. The ports are 0 for a protocol
	// other than TCP and UDP and for later fragments.
	SrcPort, DstPort uint16
	TCPFlags         uint8
	Packets          uint64
	First, Last      time.Time
}

// Drops is what the datapath dropped lately, the latest first: every entry that
// had a packet in the last hour or so, about dropsPerIf for each interface at most.
// unrecorded counts the dropped packets for which there was no room: those the
// datapath did not record since the object was loaded, and those of the entries
// that this agent removed to make room. An error when no object is loaded, or one that records no drops.
func (d *Datapath) Drops() (drops []Drop, unrecorded uint64, err error) {
	c, err := d.Counters()
	if err != nil {
		return nil, 0, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.coll == nil {
		return nil, 0, errors.New("netdp: no datapath object loaded (dp_object slot netdp)")
	}
	m := d.coll.Maps[mapDrops]
	if m == nil {
		return nil, 0, fmt.Errorf("netdp: object %s records no drops (built before %s)", d.object, mapDrops)
	}
	entries, err := readDrops(m)
	if err != nil {
		return nil, 0, err
	}
	ktime, err := ktimeCoarse()
	if err != nil {
		return nil, 0, err
	}
	now := time.Now()
	wall := func(k uint64) time.Time { return now.Add(-time.Duration(int64(ktime - k))) }
	// A container that is started again has a new veth, and goes on in its line.
	type kind struct {
		endpoint string
		key      dropKey
	}
	merged := map[kind]dropVal{}
	for k, v := range entries {
		id := kind{d.dropEndpointLocked(k, v.Last), k}
		if id.endpoint != "" {
			id.key.Ifindex = 0
		}
		if o, ok := merged[id]; ok {
			if o.Last > v.Last {
				o, v = v, o
			}
			v.First = min(v.First, o.First)
			v.Packets += o.Packets
		}
		merged[id] = v
	}
	for id, v := range merged {
		dr := Drop{
			Endpoint: id.endpoint,
			Reason:   reasonName(id.key.Reason),
			Proto:    id.key.Proto,
			SrcPort:  port(v.SPort), DstPort: port(id.key.DPort),
			TCPFlags: v.TCPFlags,
			Packets:  v.Packets,
			First:    wall(v.First), Last: wall(v.Last),
		}
		if id.key.Src != id.key.Dst || id.key.Src != [16]byte{} {
			dr.Src, dr.Dst = netip.AddrFrom16(id.key.Src).Unmap(), netip.AddrFrom16(id.key.Dst).Unmap()
		}
		drops = append(drops, dr)
	}
	slices.SortFunc(drops, func(a, b Drop) int {
		return cmp.Or(b.Last.Compare(a.Last), cmp.Compare(a.Endpoint, b.Endpoint), a.Dst.Compare(b.Dst),
			cmp.Compare(a.DstPort, b.DstPort), a.Src.Compare(b.Src), cmp.Compare(a.Proto, b.Proto), cmp.Compare(a.Reason, b.Reason))
	})
	return drops, c["drop_unrecorded"] + d.dropsForgotten, nil
}

func readDrops(m *ebpf.Map) (map[dropKey]dropVal, error) {
	if err := sameSize[dropKey, dropVal](m); err != nil {
		return nil, fmt.Errorf("netdp: %s: %w", mapDrops, err)
	}
	out := map[dropKey]dropVal{}
	var k dropKey
	var v dropVal
	it := m.Iterate()
	for it.Next(&k, &v) {
		out[k] = v
	}
	if err := it.Err(); err != nil {
		return nil, fmt.Errorf("netdp: scan %s: %w", mapDrops, err)
	}
	return out, nil
}

// reasonName names a value of the C enum counter.
func reasonName(r uint8) string {
	if int(r) < len(counterNames) {
		return counterNames[r]
	}
	return fmt.Sprintf("reason_%d", r)
}

func port(b [2]byte) uint16 { return uint16(b[0])<<8 | uint16(b[1]) }

// dropEndpointLocked is the pod a dropped packet is about. What came in on a pod's
// veth is that pod's, whatever source it carries. Else it is the pod it was
// for, by its address or, still addressed to the VIP, by the port, unless that
// pod came after the last packet: addresses are used again.
func (d *Datapath) dropEndpointLocked(k dropKey, last uint64) string {
	if p, ok := d.vethPod[k.Ifindex]; ok {
		return p.Name
	}
	dst := netip.AddrFrom16(k.Dst).Unmap()
	if dst.IsUnspecified() {
		return ""
	}
	// The last 4 bytes of a pod's IPv6 address are its IPv4 one.
	idx := d.podVeth[[4]byte(k.Dst[12:])]
	if dst == netip.AddrFrom4(d.cfg.VIP) || dst == netip.AddrFrom16(d.vip6) {
		idx = d.in[portKey{Proto: k.Proto, Port: k.DPort}].Ifindex
	}
	if p := d.vethPod[idx]; int64(last-p.Since) >= 0 {
		return p.Name
	}
	return ""
}

// nameVethLocked notes whose the host veth idx is.
func (d *Datapath) nameVethLocked(idx uint32, name string) {
	if d.vethPod[idx].Name == name {
		return
	}
	now, err := ktimeCoarse()
	if err != nil {
		return // its drops are listed without a name
	}
	d.vethPod[idx] = vethPod{Name: name, Since: now}
}

// forgetVethsLocked forgets the veths that are gone and have no entry in held.
func (d *Datapath) forgetVethsLocked(held map[uint32]uint32) {
	live := map[uint32]bool{}
	for _, idx := range d.veths {
		live[uint32(idx)] = true
	}
	for idx := range d.vethPod {
		if !live[idx] && held[idx] == 0 {
			delete(d.vethPod, idx)
		}
	}
}

// sweepDropsLocked removes the entries whose last packet is dropKeep ago and, of an
// interface that holds as many as it may, the oldest half, so that the next sweep
// sees what it drops then. It recounts the entries for the datapath: what that
// adds meanwhile is missing from the count until the next sweep.
func (d *Datapath) sweepDropsLocked(now uint64) error {
	m, n := d.coll.Maps[mapDrops], d.coll.Maps[mapDropsN]
	if m == nil || n == nil {
		d.forgetVethsLocked(nil)
		return nil
	}
	entries, err := readDrops(m)
	if err != nil {
		return err
	}
	perIf := map[uint32][]dropKey{}
	var stale, crowded []dropKey
	for k, v := range entries {
		if int64(now-v.Last) >= int64(dropKeep) {
			stale = append(stale, k)
		} else {
			perIf[k.Ifindex] = append(perIf[k.Ifindex], k)
		}
	}
	held := map[uint32]uint32{}
	for idx, keys := range perIf {
		if len(keys) >= dropsPerIf {
			slices.SortFunc(keys, func(a, b dropKey) int { return cmp.Compare(entries[b].Last, entries[a].Last) })
			crowded = append(crowded, keys[dropsPerIf/2:]...)
			keys = keys[:dropsPerIf/2]
		}
		held[idx] = uint32(len(keys))
	}
	var errs []error
	remove := func(k dropKey) (v dropVal) {
		if err := m.LookupAndDelete(k, &v); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			errs = append(errs, err)
		}
		return v
	}
	for _, k := range stale {
		remove(k)
	}
	for _, k := range crowded {
		d.dropsForgotten += remove(k).Packets
	}
	d.forgetVethsLocked(held)
	return errors.Join(append(errs, syncMap(n, held))...)
}

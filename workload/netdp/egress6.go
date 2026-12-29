package netdp

import (
	"cmp"
	"errors"
	"fmt"
	"hash/fnv"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/on-keyday/kscale/workload"
)

// Egress over IPv6 (docs/egress-ipv6.md; "egress over IPv6" in netdp.c). Its sessions are in
// the tables of the IPv4 ones, where an ID stands for each IPv6 address (isID6).

const (
	mapAllow6      = "netdp_egress_allow6"
	mapExcept6     = "netdp_egress_except6"
	mapLocalAddrs6 = "netdp_local_addrs6"
	mapSNATCfg6    = "netdp_snat6_cfg"
	mapRemote6     = "netdp_remote6"
	mapRemote6Addr = "netdp_remote6_addr"
)

// egressAllow6Key mirrors struct egress_allow6_key.
type egressAllow6Key struct {
	Prefixlen uint32
	PodIP     [4]byte
	Proto     uint8
	Pad       uint8
	Port      [2]byte // 0 = every port
	Dst       [16]byte
}

const (
	egressAllow6Max  = 8192 // netdp_egress_allow6
	egressExcept6Max = 1024 // netdp_egress_except6
)

type egressExcept6Key struct {
	Prefixlen uint32
	Dst       [16]byte
}

// snat6Cfg mirrors struct snat6_cfg: the IPv6 source of the egress SNAT, and its ID.
type snat6Cfg struct {
	Addr [16]byte
	ID   [4]byte
	Pad  uint32
}

// remote6 mirrors struct remote6.
type remote6 struct {
	Seen uint64
	ID   [4]byte
	Pad  uint32
}

// isID6 reports whether an address in the session tables stands for an IPv6 one.
func isID6(ip [4]byte) bool { return ip[0] >= 0xf0 }

// addrID6 is the ID of an address of the node. It follows from the address, so that a
// restarted agent finds the sessions of the one before.
func addrID6(a [16]byte) [4]byte {
	h := fnv.New32a()
	h.Write(a[:])
	id := [4]byte(h.Sum(nil))
	id[0] |= 0xf0
	return id
}

// allow6Mark is the entry of netdp_egress_allow without which the pod's IPv6 allows do
// not count: an older agent that takes the maps over deletes it.
func allow6Mark(podIP [4]byte) egressAllowKey {
	return egressAllowKey{Prefixlen: egressAllowFixedBits + 32, PodIP: podIP, Proto: unix.IPPROTO_IPV6}
}

// claimEgress6 is claimEgress for the rules with an IPv6 destination.
func claimEgress6(egress map[egressAllowKey]uint8, egress6 map[egressAllow6Key]uint8, name string, podIP [4]byte, rules []workload.EgressRule) error {
	add := map[egressAllow6Key]uint8{}
	for _, r := range rules {
		if !r.IsIPv6() {
			continue
		}
		proto, err := protoNumber(r.Proto)
		if err != nil {
			return fmt.Errorf("%s: egress %v: %w", name, r, err)
		}
		p := r.Prefix.Masked()
		add[egressAllow6Key{
			Prefixlen: egressAllowFixedBits + uint32(p.Bits()),
			PodIP:     podIP, Proto: proto, Port: be16(r.Port), Dst: p.Addr().As16(),
		}] = uint8(p.Bits())
	}
	if len(add) == 0 {
		return nil
	}
	if len(egress6)+len(add) > egressAllow6Max || len(egress) >= egressAllowMax {
		return fmt.Errorf("%s: %d IPv6 egress rules do not fit (%s holds %d, %d in use)", name, len(add), mapAllow6, egressAllow6Max, len(egress6))
	}
	maps.Copy(egress6, add)
	egress[allow6Mark(podIP)] = 32
	return nil
}

// egressExcept6Map is what netdp_egress_except6 holds: the IPv6 ranges of
// workload.EgressExcepts and, as soft ones, the networks the node is on.
func egressExcept6Map(nets []netip.Prefix) map[egressExcept6Key]egressExcept {
	out := map[egressExcept6Key]egressExcept{}
	for _, p := range nets {
		out[except6Key(p)] = egressExcept{Bits: uint8(p.Bits())}
	}
	for p, e := range builtinExcepts() {
		if p.Addr().Is6() {
			out[except6Key(p)] = e
		}
	}
	return out
}

func except6Key(p netip.Prefix) egressExcept6Key {
	return egressExcept6Key{Prefixlen: uint32(p.Bits()), Dst: p.Masked().Addr().As16()}
}

// hasEgress6 reports whether coll lets pods out over IPv6 (an object built before that
// does not).
func hasEgress6(coll *ebpf.Collection) bool {
	for _, m := range []string{mapAllow6, mapExcept6, mapLocalAddrs6, mapSNATCfg6, mapRemote6, mapRemote6Addr} {
		if coll.Maps[m] == nil {
			return false
		}
	}
	return true
}

// fillEgress6Locked fills a new object's maps for the IPv6 egress. The source is last: if
// something did not go in, the object has none and lets nothing out over IPv6. That is no
// reason to refuse the object, which has the pods' other traffic to carry.
func (d *Datapath) fillEgress6Locked(coll *ebpf.Collection) error {
	if !hasEgress6(coll) {
		return nil
	}
	// The allows also without the limits: SetLocal6 may bring those and the source later.
	if err := errors.Join(d.syncLimits6Locked(coll), syncAllow6(coll, d.egress6)); err != nil {
		return err
	}
	return coll.Maps[mapSNATCfg6].Put(uint32(0), d.snat6)
}

func syncAllow6(coll *ebpf.Collection, egress6 map[egressAllow6Key]uint8) error {
	if !hasEgress6(coll) {
		return nil
	}
	return syncMap(coll.Maps[mapAllow6], egress6)
}

// syncLimits6Locked writes the ranges carved out of the allows, and the node's addresses.
func (d *Datapath) syncLimits6Locked(coll *ebpf.Collection) error {
	if !hasEgress6(coll) {
		return nil
	}
	local := map[[16]byte]uint8{}
	for a := range d.localAddrs6 {
		local[a] = 1
	}
	return errors.Join(
		replaceMap(coll.Maps[mapExcept6], egressExcept6Map(d.nets6)),
		replaceMap(coll.Maps[mapLocalAddrs6], local))
}

// writeLimits6Locked is syncLimits6Locked for the object that runs. If it fails, pods send
// nothing over IPv6 until SetLocal6 succeeds: the allows may be without a limit.
func (d *Datapath) writeLimits6Locked() error {
	if d.coll == nil {
		return nil
	}
	err := d.syncLimits6Locked(d.coll)
	if err == nil {
		return nil
	}
	d.nets6 = nil // takes the source away
	return errors.Join(err, d.refreshSNAT6Locked())
}

// replaceMap is syncMap for what limits the allows: what is there already is not written
// again, and what is new goes in before the old goes, so that an address in both (a network
// that got another prefix length) is in the map all the time.
func replaceMap[K, V comparable](m *ebpf.Map, want map[K]V) error {
	have := map[K]V{}
	var k K
	var v V
	it := m.Iterate()
	for it.Next(&k, &v) {
		have[k] = v
	}
	if err := it.Err(); err != nil {
		return err
	}
	put := func() error {
		for k, v := range want {
			if old, ok := have[k]; !ok || old != v {
				if err := m.Put(k, v); err != nil {
					return err // not one for each of the entries that find no room
				}
			}
		}
		return nil
	}
	remove := func() (err error) {
		for k := range have {
			if _, ok := want[k]; !ok {
				if e := m.Delete(k); !errors.Is(e, ebpf.ErrKeyNotExist) {
					err = errors.Join(err, e)
				}
			}
		}
		return err
	}
	if put() != nil { // there may be no room for both
		return errors.Join(remove(), put())
	}
	return remove()
}

func pruneEgress6(coll *ebpf.Collection, egress6 map[egressAllow6Key]uint8) error {
	if coll.Maps[mapAllow6] == nil {
		return nil
	}
	return pruneMap(coll.Maps[mapAllow6], egress6)
}

// egress6MissingLocked says why pods that declare IPv6 destinations reach none (nil: they
// do, or none declares any). Their other egress works.
func (d *Datapath) egress6MissingLocked() error {
	pods := map[[4]byte]bool{}
	for k := range d.egress6 {
		pods[k.PodIP] = true
	}
	if len(pods) == 0 {
		return nil
	}
	var errs []error
	if d.coll != nil && !hasEgress6(d.coll) {
		errs = append(errs, fmt.Errorf("netdp: %d pods declare IPv6 egress, but the loaded object was built before it: they reach nothing over IPv6", len(pods)))
	} else if d.snat6 == (snat6Cfg{}) {
		errs = append(errs, fmt.Errorf("netdp: %d pods declare IPv6 egress, but interface %q has no IPv6 address to send from, or the node's IPv6 networks are not known: they reach nothing over IPv6", len(pods), d.nic))
	}
	for ip := range pods {
		if _, ok := d.podIP6[ip]; !ok {
			errs = append(errs, fmt.Errorf("netdp: the pod at %v declares IPv6 egress, but has no IPv6 address", netip.AddrFrom4(ip)))
		}
	}
	return errors.Join(errs...)
}

// never6 reports whether p is in a range that no declaration opens.
func never6(p netip.Prefix) bool {
	return slices.ContainsFunc(workload.EgressExcepts, func(e workload.EgressExcept) bool {
		return e.Hard && e.Prefix.Bits() <= p.Bits() && e.Prefix.Contains(p.Addr())
	})
}

// SetLocal6 replaces the node's own IPv6 addresses, which no egress reaches, and the IPv6
// networks it is on. Like the private IPv4 ranges, one of these is reached only by a rule at
// least as specific as it is: "::/0" stands for the internet, not for the node's neighbours,
// which have addresses of the internet, too. Until it was called, and after it failed until
// it succeeds, no pod sends anything over IPv6.
func (d *Datapath) SetLocal6(addrs []netip.Addr, nets []netip.Prefix) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.localAddrs6 = map[[16]byte]bool{}
	for _, a := range addrs {
		// What no egress reaches anyway takes no room: each pod's veth has a link-local one.
		if a.Is6() && !never6(netip.PrefixFrom(a, a.BitLen())) {
			d.localAddrs6[a.As16()] = true
		}
	}
	want := []netip.Prefix{}
	for _, p := range nets {
		p = p.Masked()
		if p.Addr().Is6() && !never6(p) && !slices.Contains(want, p) {
			want = append(want, p)
		}
	}
	slices.SortFunc(want, func(a, b netip.Prefix) int { return cmp.Or(a.Addr().Compare(b.Addr()), a.Bits()-b.Bits()) })
	if d.nets6 == nil || !slices.Equal(d.nets6, want) {
		d.logger.Info("netdp: IPv6 networks of the node, reached only by an egress entry as specific", "networks", want)
	}
	d.nets6 = want
	if n := len(want) + len(workload.EgressExcepts); n > egressExcept6Max {
		d.nets6 = nil // takes the source away
		return errors.Join(fmt.Errorf("netdp: the node is on %d IPv6 networks, too many for %s", len(want), mapExcept6), d.refreshSNAT6Locked())
	}
	if err := d.writeLimits6Locked(); err != nil {
		return err
	}
	return d.refreshSNAT6Locked()
}

// refreshSNAT6Locked is refreshSNATLocked for the IPv6 source. The object holds one only
// while it also holds the networks of the node: readBackLocked goes by that. So an address
// that is on none of the networks known is no source: the node has moved since they were read.
func (d *Datapath) refreshSNAT6Locked() error {
	var want snat6Cfg
	if d.nic != "" && d.nets6 != nil {
		l, err := netlink.LinkByName(d.nic)
		if err != nil {
			return fmt.Errorf("netdp: IPv6 snat source: interface %q: %w", d.nic, err)
		}
		addrs, err := netlink.AddrList(l, netlink.FAMILY_V6)
		if err != nil {
			return fmt.Errorf("netdp: IPv6 snat source: addresses of %q: %w", d.nic, err)
		}
		if a := primaryIPv6(d.onNets6Locked(addrs), d.vip6, d.snat6.Addr); a.IsValid() {
			want = snat6Cfg{Addr: a.As16(), ID: addrID6(a.As16())}
		}
	}
	changed := want != d.snat6
	d.snat6 = want
	if changed {
		d.logger.Info("netdp: IPv6 egress snat source", "interface", d.nic, "address", d.snat6Addr())
	}
	if d.coll == nil || !hasEgress6(d.coll) {
		return nil
	}
	if changed {
		d.recordSNATIP6Locked()
	}
	// Also unchanged: the write before may have failed.
	return d.coll.Maps[mapSNATCfg6].Put(uint32(0), d.snat6)
}

// onNets6Locked is addrs without those that are neither on the networks known nor in one of
// the built-in ranges, whose neighbours are shut off anyway.
func (d *Datapath) onNets6Locked(addrs []netlink.Addr) []netlink.Addr {
	return slices.DeleteFunc(addrs, func(a netlink.Addr) bool {
		ip, ok := netip.AddrFromSlice(a.IP)
		return !ok || !slices.ContainsFunc(d.nets6, func(p netip.Prefix) bool { return p.Contains(ip) }) &&
			!slices.ContainsFunc(workload.EgressExcepts, func(e workload.EgressExcept) bool { return e.Prefix.Contains(ip) })
	})
}

// snat6Addr is the address in d.snat6 (invalid: none).
func (d *Datapath) snat6Addr() netip.Addr {
	if d.snat6 == (snat6Cfg{}) {
		return netip.Addr{}
	}
	return netip.AddrFrom16(d.snat6.Addr)
}

// primaryIPv6 picks the source among an interface's addresses: a global one that is not
// the VIP nor a temporary one (RFC 8981), which would take the sessions with it when it
// ends. One of the internet goes before a unique local one, and all go before a
// deprecated one. Among equals it stays with current.
func primaryIPv6(addrs []netlink.Addr, vip, current [16]byte) netip.Addr {
	var best netip.Addr
	bestRank := 0
	for _, a := range addrs {
		ip, ok := netip.AddrFromSlice(a.IP)
		if !ok || !ip.Is6() || ip.Is4In6() || ip.As16() == vip || a.Scope != unix.RT_SCOPE_UNIVERSE ||
			a.Flags&(unix.IFA_F_TEMPORARY|unix.IFA_F_TENTATIVE|unix.IFA_F_DADFAILED) != 0 {
			continue
		}
		rank := 1
		if ip.As16() == current {
			rank++
		}
		if !ip.IsPrivate() {
			rank += 2
		}
		if a.Flags&unix.IFA_F_DEPRECATED == 0 {
			rank += 4
		}
		if rank > bestRank {
			best, bestRank = ip, rank
		}
	}
	return best
}

// sourceAddr6 is the address that coll's IPv6 egress uses (invalid: none).
func sourceAddr6(coll *ebpf.Collection) netip.Addr {
	var sc snat6Cfg
	if m := coll.Maps[mapSNATCfg6]; m == nil || m.Lookup(uint32(0), &sc) != nil || sc.ID == [4]byte{} {
		return netip.Addr{}
	}
	return netip.AddrFrom16(sc.Addr)
}

// recordSNATIP6Locked is recordSNATIPLocked for the IPv6 source.
func (d *Datapath) recordSNATIP6Locked() {
	next := d.snat6Addr()
	if d.egressLog == nil || !next.IsValid() {
		return
	}
	if prev := d.egressLog.Addr6(); prev.IsValid() && prev != next {
		if m := d.coll.Maps[mapSNATCfg6]; m != nil && sourceAddr6(d.coll) != next {
			if err := m.Put(uint32(0), snat6Cfg{}); err != nil {
				d.logger.Warn("netdp: IPv6 egress snat source", "error", err)
			}
		}
		if err := d.endWhereLocked(d.coll, func(k snatKey) bool { return isID6(k.RemoteIP) }, func(k snatKey, v snatVal) bool {
			a, _, ok := d.reservationLocked(d.coll, k, v)
			return ok && a == next
		}); err != nil {
			d.logger.Warn("netdp: egress sessions from the previous IPv6 address", "error", err)
		}
	}
	d.egressLog.SetAddr(next)
}

// remoteAddr is the remote address of a session of coll. It is invalid if nothing says
// which IPv6 address the ID stood for: an object from before them ran in between.
func remoteAddr(coll *ebpf.Collection, ip [4]byte) netip.Addr {
	if !isID6(ip) {
		return netip.AddrFrom4(ip)
	}
	var a [16]byte
	if m := coll.Maps[mapRemote6Addr]; m == nil || m.Lookup(ip, &a) != nil {
		return netip.Addr{}
	}
	return netip.AddrFrom16(a)
}

// remote6Grace is how long the sweep leaves an address without a session. The programs
// note that it is used (at most FLOW_REFRESH_NS late) before they record the session.
const remote6Grace = 10 * time.Second

// sweepRemote6 removes the IDs of the IPv6 addresses that no session has. used are those
// of the sessions seen since now, which was read before them.
func sweepRemote6(coll *ebpf.Collection, now uint64, used map[[4]byte]bool) error {
	if !hasEgress6(coll) {
		return nil
	}
	ids, addrs := coll.Maps[mapRemote6], coll.Maps[mapRemote6Addr]
	idle := func(r remote6) bool { return !used[r.ID] && int64(now-r.Seen) >= int64(remote6Grace) }
	remove := func(m *ebpf.Map, k any) error {
		if err := m.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return err
		}
		return nil
	}
	var gone [][16]byte
	var a [16]byte
	var r remote6
	it := ids.Iterate()
	for it.Next(&a, &r) {
		if idle(r) {
			gone = append(gone, a)
		}
	}
	errs := []error{it.Err()}
	for _, a := range gone {
		if ids.Lookup(a, &r) != nil || !idle(r) {
			continue
		}
		// The address first: until its ID is free, no other address gets it.
		if err := ids.LookupAndDelete(a, &r); err != nil {
			if !errors.Is(err, ebpf.ErrKeyNotExist) {
				errs = append(errs, err)
			}
			continue
		}
		if !idle(r) && ids.Update(a, r, ebpf.UpdateNoExist) == nil {
			continue // a pod sent there just now
		}
		errs = append(errs, remove(addrs, r.ID))
	}
	// An ID without its address, from a program or an agent that stopped in between. The
	// programs write the ID first, so look twice.
	var id [4]byte
	var orphans [][4]byte
	orphan := func(id [4]byte, a [16]byte) bool { return !used[id] && (ids.Lookup(a, &r) != nil || r.ID != id) }
	it = addrs.Iterate()
	for it.Next(&id, &a) {
		if orphan(id, a) {
			orphans = append(orphans, id)
		}
	}
	errs = append(errs, it.Err())
	if len(orphans) > 0 {
		time.Sleep(time.Millisecond)
	}
	for _, id := range orphans {
		if addrs.Lookup(id, &a) == nil && orphan(id, a) {
			errs = append(errs, remove(addrs, id))
		}
	}
	return errors.Join(errs...)
}

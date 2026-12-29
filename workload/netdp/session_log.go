package netdp

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"

	"github.com/on-keyday/kscale/workload/egresslog"
)

// Whose an egress session was, for later (docs/egress-owner.md). The table
// netdp_snat is the record of the sessions that are not over, and it outlives the
// agent (pin.go). The agent hands a session to the egresslog.Log before it takes
// it out of the table, which only the agent does: the sweep when it has expired,
// and the functions here when its pod IP or the node's address passes on. The log writes
// it to the disk later, so that nothing here waits for the disk with d.mu held:
// until then recordMark is out of the table. So
// every entry of the table belongs to the pod that has its address now, or had it last (but recordMark).

// Option is an option of New and NewPinned.
type Option func(*Datapath)

// WithEgressLog records the egress sessions in l.
func WithEgressLog(l *egresslog.Log) Option { return func(d *Datapath) { d.egressLog = l } }

// recordMark is an entry of the table that is no session: its pod IP is 0.0.0.0, and it
// counts as expired since it was made. An agent that records nothing (an older
// one, or --egress-log-dir none) sweeps it with the sessions it removes, so when it is
// gone, sessions may be too. The agent takes it out itself while the log has not saved
// what it knows (markLocked): if the agent dies then, the next one finds a gap.
var recordMark = snatKey{}

type snatEntry struct {
	k snatKey
	v snatVal
}

// openSessions sums up the sessions that a sweep leaves in the table.
type openSessions struct {
	at     time.Time // when the sweep began: now is of then
	now    uint64
	n      int
	oldest time.Duration // the age of the oldest
	// unknown: there is one whose start is not known.
	unknown bool
}

func (o *openSessions) add(v snatVal) {
	o.n++
	if age, ok := sessionAge(v, o.now); ok {
		o.oldest = max(o.oldest, age)
	} else {
		o.unknown = true
	}
}

// clockLag is how far CLOCK_MONOTONIC_COARSE, which Created and ktimeCoarse are of, can be
// behind: a jiffy, 10 ms at the most.
const clockLag = 10 * time.Millisecond

// sessionAge is how long before now (ktime) v began, to within a tick, never too
// short. ok is false when an object that did not note it began the session.
func sessionAge(v snatVal, now uint64) (time.Duration, bool) {
	if v.Created == 0 {
		return 0, false
	}
	ticks := uint32(now>>snatTickShift) - v.Created // the ticks wrap
	if int32(ticks) < 0 {
		ticks = 0 // stamped after now was read
	}
	return time.Duration(uint64(ticks)<<snatTickShift+now&(1<<snatTickShift-1)) + clockLag, true
}

// bootID names this boot of the node: map IDs start again with each.
var bootID = sync.OnceValue(func() string {
	b, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	return strings.TrimSpace(string(b))
})

// tableID names the session table of coll ("": it has none).
func tableID(coll *ebpf.Collection) string {
	if coll == nil || coll.Maps["netdp_snat"] == nil {
		return ""
	}
	info, err := coll.Maps["netdp_snat"].Info()
	if err != nil {
		return ""
	}
	id, ok := info.ID()
	if !ok {
		return ""
	}
	return fmt.Sprintf("%s/%d", bootID(), id)
}

// recordTableLocked is useTableLocked for the loaded object.
func (d *Datapath) recordTableLocked() { d.useTableLocked(d.coll, false) }

// useTableLocked tells the log that the table of coll is in use, and the address its
// sessions leave from. It comes before all else that is done with a table: it finds
// that recordMark is missing, and puts it back. adopted: a previous agent made it.
func (d *Datapath) useTableLocked(coll *ebpf.Collection, adopted bool) {
	if d.egressLog == nil {
		return
	}
	id := tableID(coll)
	if id == "" {
		return
	}
	var v snatVal
	marked := coll.Maps["netdp_snat"].Lookup(recordMark, &v) == nil
	d.egressLog.UseTable(id, marked || d.unmarked == id, adopted, time.Now())
	d.markLocked(coll)
	if a := sourceAddr(coll); a.IsValid() {
		d.egressLog.SetAddr(a)
	}
	if a := sourceAddr6(coll); a.IsValid() {
		d.egressLog.SetAddr(a)
	}
}

// sourceAddr is the address that coll's egress SNAT uses (invalid: none).
func sourceAddr(coll *ebpf.Collection) netip.Addr {
	var sc snatCfg
	if m := coll.Maps["netdp_snat_cfg"]; m == nil || m.Lookup(uint32(0), &sc) != nil || sc.SNATIP == [4]byte{} {
		return netip.Addr{}
	}
	return netip.AddrFrom4(sc.SNATIP)
}

// markLocked puts recordMark into the table of coll, or takes it out until the log has
// saved what it knows. Whatever leaves the table is handed to the log and followed by
// this first.
func (d *Datapath) markLocked(coll *ebpf.Collection) {
	m := coll.Maps["netdp_snat"]
	var v snatVal
	marked := m.Lookup(recordMark, &v) == nil
	if d.egressLog.Behind() {
		if !marked || m.Delete(recordMark) == nil {
			d.unmarked = tableID(coll)
		}
		if !d.awaiting {
			d.awaiting = true
			go d.markWhenSaved(d.egressLog)
		}
		return
	}
	now, err := ktimeCoarse()
	if marked || err != nil {
		return
	}
	if err := m.Put(recordMark, snatVal{Seen: now - uint64(24*time.Hour)}); err != nil {
		d.logger.Warn("netdp: egress log: mark the session table", "error", err)
		d.unmarked = tableID(coll) // full: no reason for a gap at each sweep
		return
	}
	d.unmarked = ""
}

// markWhenSaved puts recordMark back once the log has written everything. If the log
// cannot, that is left to the next sweep, which has it try again.
func (d *Datapath) markWhenSaved(log *egresslog.Log) {
	for {
		err := log.Flush(context.Background())
		d.mu.Lock()
		behind := log.Behind()
		if behind && err == nil { // it was handed more since
			d.mu.Unlock()
			continue
		}
		d.awaiting = false
		if coll := d.runningLocked(); !behind && !d.closed && d.egressLog == log && tableID(coll) != "" {
			d.markLocked(coll)
		}
		d.mu.Unlock()
		return
	}
}

// closeLogTimeout is how long Close waits for the log. The disk may have stopped; what is
// not written then is a gap for the next agent.
const closeLogTimeout = 5 * time.Second

// closeLogLocked has the log write everything before the agent ends.
func (d *Datapath) closeLogLocked() {
	d.closed = true
	if d.egressLog == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), closeLogTimeout)
	defer cancel()
	if err := d.egressLog.Flush(ctx); err != nil {
		d.logger.Warn("netdp: egress log not written to its end", "error", err)
	}
	if coll := d.runningLocked(); d.pinDir != "" && tableID(coll) != "" && !d.egressLog.Behind() {
		d.markLocked(coll)
	}
}

// recordReplacedLocked records the sessions of the object that ran before d.coll,
// unless its table was carried over. Then those go that left from another address
// than the new object's, and those over IPv6 if the new object was built before them: it
// uses none of them, and only prev knows the addresses that their IDs stand for.
func (d *Datapath) recordReplacedLocked(prev *ebpf.Collection) {
	if d.egressLog == nil {
		return
	}
	if prev != nil && tableID(prev) != tableID(d.coll) {
		d.recordAllLocked(prev)
	} else if prev != nil {
		d.useTableLocked(prev, false)
		if hasEgress6(prev) && !hasEgress6(d.coll) {
			if err := d.endWhereLocked(prev, func(k snatKey) bool { return isID6(k.RemoteIP) }, nil); err != nil {
				d.logger.Warn("netdp: egress sessions over IPv6 before an object without them", "error", err)
			}
		}
		d.recordSNATIPLocked()
		d.recordSNATIP6Locked()
	}
	d.recordTableLocked()
}

// recordAllLocked records every session of coll, whose table is about to go.
func (d *Datapath) recordAllLocked(coll *ebpf.Collection) {
	if d.egressLog == nil || coll == nil || coll.Maps["netdp_snat"] == nil {
		return
	}
	d.useTableLocked(coll, false)
	err := d.endWhereLocked(coll, func(snatKey) bool { return true }, nil)
	if err != nil {
		// The table still counts as in use: the next one leaves a gap.
		d.logger.Warn("netdp: egress sessions not recorded", "error", err)
		return
	}
	d.egressLog.EndTable(tableID(coll), time.Now())
}

// recordSNATIPLocked ends the sessions that left from another address than the
// one the SNAT is about to use: no packet uses them again. The programs open no
// session until the caller has written the new address, if it is not there yet.
func (d *Datapath) recordSNATIPLocked() {
	if d.egressLog == nil || d.snat.SNATIP == [4]byte{} {
		return
	}
	next := netip.AddrFrom4(d.snat.SNATIP)
	if prev := d.egressLog.Addr(); prev.IsValid() && prev != next {
		if sourceAddr(d.coll) != next {
			off := d.snat
			off.SNATIP = [4]byte{}
			if err := writeSNATCfg(d.coll, off); err != nil {
				d.logger.Warn("netdp: egress snat source", "error", err)
			}
		}
		if err := d.endWhereLocked(d.coll, func(k snatKey) bool { return !isID6(k.RemoteIP) }, func(k snatKey, v snatVal) bool {
			a, _, ok := d.reservationLocked(d.coll, k, v)
			return ok && a == next // the new object's first ones
		}); err != nil {
			d.logger.Warn("netdp: egress sessions from the previous address", "error", err)
		}
	}
	d.egressLog.SetAddr(next)
}

// recordOwnersLocked notes whose the pod IPs are, before SetEndpoints gives them
// to their pods. When an address has another pod than the log says, the sessions of
// the pods that had it are recorded and ended: their veths are gone, so nothing uses
// them. An address that no pod has stays its last pod's.
//
// The log may be behind: the pod can have been there for long, under an agent that
// did not record, or its owner was not saved. So a session whose reservation is of the
// pod's veth stays, as does the pod's binding: that traffic goes on. A session without
// a reservation goes. Even if it is the pod's own, that breaks nothing: the datapath
// gives its next packet a new port in any case.
//
// When the reservations cannot be read (a pinned object of another layout, or without the
// pin of their table, which runs on until this agent's is loaded), all sessions stay, and
// the new owner is unsure: whose of the pods that had the address a session is cannot be
// told.
func (d *Datapath) recordOwnersLocked(owners []egresslog.Owner) error {
	if d.egressLog == nil {
		return nil
	}
	passed := map[[4]byte]uint32{} // to which veth
	for _, o := range owners {
		if prev, ok := d.egressLog.Owner(o.PodIP); !ok || prev != o {
			passed[o.PodIP.As4()] = o.Ifindex
		}
	}
	coll := d.runningLocked()
	d.useTableLocked(coll, false)
	var errs []error
	if len(passed) > 0 && coll != nil && coll.Maps["netdp_snat"] != nil {
		// Without a binding the address sends nothing.
		if m := coll.Maps["netdp_pod_veth"]; m != nil {
			for ip, to := range passed {
				var bound uint32
				if m.Lookup(ip, &bound) == nil && bound == to {
					continue
				}
				if err := m.Delete(ip); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
					errs = append(errs, fmt.Errorf("netdp_pod_veth: %w", err))
				}
			}
		}
		if rev := coll.Maps["netdp_snat_rev"]; rev == nil || sameSize[snatRevKey, snatRev](rev) != nil {
			for i := range owners {
				if _, ok := passed[owners[i].PodIP.As4()]; ok {
					owners[i].Unsure = true
				}
			}
		} else if err := d.endWhereLocked(coll, func(k snatKey) bool { _, ok := passed[k.PodIP]; return ok }, func(k snatKey, v snatVal) bool {
			_, rv, ok := d.reservationLocked(coll, k, v)
			return ok && rv.Ifindex == passed[k.PodIP]
		}); err != nil {
			errs = append(errs, fmt.Errorf("egress sessions of a pod that is gone: %w", err))
		}
	}
	d.egressLog.SetOwners(owners)
	if tableID(coll) != "" {
		d.markLocked(coll)
	}
	return notWithdrawn(errors.Join(errs...))
}

// reservationLocked is the port reservation of the session, with the address it
// is for; ok is false when the session has none, or another session took it over.
func (d *Datapath) reservationLocked(coll *ebpf.Collection, k snatKey, v snatVal) (a netip.Addr, rv snatRev, ok bool) {
	rev := coll.Maps["netdp_snat_rev"]
	if rev == nil {
		return a, rv, false
	}
	addrs := d.egressLog.Addrs()
	if d.snat.SNATIP != [4]byte{} { // the log is told of a new one after the old one's sessions went
		addrs = append(addrs, netip.AddrFrom4(d.snat.SNATIP))
	}
	if a := d.snat6Addr(); a.IsValid() {
		addrs = append(addrs, a)
	}
	for _, a := range addrs {
		if a.Is6() != isID6(k.RemoteIP) {
			continue
		}
		var from [4]byte
		if a.Is6() {
			from = addrID6(a.As16())
		} else {
			from = a.As4()
		}
		rk := snatRevKey{RemoteIP: k.RemoteIP, SNATIP: from, RemotePort: k.RemotePort, SNATPort: v.SNATPort, Proto: k.Proto}
		if rev.Lookup(rk, &rv) == nil && rv.PodIP == k.PodIP && rv.PodPort == k.PodPort {
			return a, rv, true
		}
	}
	return netip.Addr{}, snatRev{}, false
}

// endWhereLocked records and removes the sessions of coll whose key is one match
// wants, but for those that go on (goesOn nil: none).
func (d *Datapath) endWhereLocked(coll *ebpf.Collection, match func(snatKey) bool, goesOn func(snatKey, snatVal) bool) error {
	var list []snatEntry
	var k snatKey
	var v snatVal
	m := coll.Maps["netdp_snat"]
	if err := sameSize[snatKey, snatVal](m); err != nil {
		return fmt.Errorf("netdp_snat: %w", err)
	}
	it := m.Iterate()
	for it.Next(&k, &v) {
		if k != recordMark && match(k) {
			list = append(list, snatEntry{k, v})
		}
	}
	scanErr := it.Err()
	if goesOn != nil {
		list = slices.DeleteFunc(list, func(e snatEntry) bool { return goesOn(e.k, e.v) })
	}
	_, err := d.endSessionsLocked(coll, list, goesOn)
	return errors.Join(scanErr, err)
}

// endSessionsLocked hands the sessions to the log, then removes them from the table, and
// returns how many it removed. An agent that dies before the log has written them
// leaves a gap (recordMark). One that the pod used in between is
// recorded again, now or, if it goes on, when it is over: goesOn (nil: none does)
// is asked right before the removal.
func (d *Datapath) endSessionsLocked(coll *ebpf.Collection, list []snatEntry, goesOn func(snatKey, snatVal) bool) (int, error) {
	if len(list) == 0 {
		return 0, nil
	}
	if err := d.writeSessionsLocked(coll, list); err != nil {
		// The sessions go all the same: a full table would stop the pods. The
		// log keeps what is missing from it.
		d.logger.Warn("netdp: ended egress sessions not recorded", "sessions", len(list), "error", err)
	}
	var errs []error
	var again []snatEntry
	n := 0
	m := coll.Maps["netdp_snat"]
	for _, e := range list {
		var last snatVal
		if goesOn != nil && m.Lookup(e.k, &last) == nil && goesOn(e.k, last) {
			continue
		}
		if err := m.LookupAndDelete(e.k, &last); err != nil {
			if !errors.Is(err, ebpf.ErrKeyNotExist) {
				errs = append(errs, err)
			}
			continue
		}
		n++
		if last != e.v {
			again = append(again, snatEntry{e.k, last})
		}
	}
	if err := d.writeSessionsLocked(coll, again); err != nil {
		d.logger.Warn("netdp: ended egress sessions not recorded", "sessions", len(again), "error", err)
	}
	return n, errors.Join(errs...)
}

func (d *Datapath) writeSessionsLocked(coll *ebpf.Collection, list []snatEntry) error {
	if d.egressLog == nil || len(list) == 0 {
		return nil
	}
	ss, err := d.sessionsLocked(coll, list)
	if err != nil {
		return err
	}
	d.egressLog.Append(ss, time.Now())
	d.markLocked(coll) // before the sessions go
	return nil
}

// sessionsLocked is the entries as the log has them.
func (d *Datapath) sessionsLocked(coll *ebpf.Collection, list []snatEntry) ([]egresslog.Session, error) {
	now := time.Now() // first: a session does not begin later for a delay in between
	ktime, err := ktimeCoarse()
	if err != nil {
		return nil, err
	}
	out := make([]egresslog.Session, 0, len(list))
	for _, e := range list {
		k, v := e.k, e.v
		seen := time.Duration(max(int64(ktime-v.Seen), 0))
		s := egresslog.Session{
			Proto: k.Proto, PodPort: port(k.PodPort), Port: port(v.SNATPort),
			Remote: netip.AddrPortFrom(remoteAddr(coll, k.RemoteIP), port(k.RemotePort)),
			Last:   now.Add(-seen), Moved: v.Moved != 0,
		}
		if age, ok := sessionAge(v, ktime); ok {
			s.First = now.Add(-age)
		}
		// Seen is not renewed by every packet, and past a learned address's TTL
		// by none until the remote answers.
		after := flowRefresh
		if v.State == snatNew {
			after = time.Duration(d.sessionTimeout(k.Proto, v.State))
		}
		if s.Until = s.Last.Add(after); s.Until.After(now) {
			s.Until = now
		}
		s.Owner, _ = d.egressLog.Owner(netip.AddrFrom4(k.PodIP))
		if s.Addr = d.egressLog.Addr(); isID6(k.RemoteIP) {
			s.Addr = d.egressLog.Addr6()
		}
		// The reservation, while it is this session's, says which veth it came
		// from and which address it left from. It says so also when the log could not
		// be told of the pod, or an object ran on that nobody drove.
		// Without one, it is the owner's if no other pod can have had the address.
		sure := s.Owner.Boot == bootID() && !s.Owner.Unsure
		if a, rv, ok := d.reservationLocked(coll, k, v); ok {
			s.Addr = a
			sure = s.Owner.Boot == bootID() && rv.Ifindex == s.Owner.Ifindex
		}
		if !sure {
			s.Owner = egresslog.Owner{}
		}
		s.Owner.PodIP = netip.AddrFrom4(k.PodIP)
		out = append(out, s)
	}
	return out, nil
}

// checkpointLocked notes what the table holds, for the case that it is gone when
// the agent looks next (a reboot).
func (d *Datapath) checkpointLocked(o openSessions) {
	if d.egressLog == nil {
		return
	}
	now := time.Now()
	var oldest time.Time // not known
	if !o.unknown {
		oldest = o.at.Add(-o.oldest)
	}
	d.egressLog.Checkpoint(now, o.n, oldest)
	d.markLocked(d.coll)
}

// EgressSessions finds the sessions, open or over, that match q, and says what of
// that time is not known. An error when they are not recorded.
func (d *Datapath) EgressSessions(ctx context.Context, q egresslog.Query) (egresslog.Result, error) {
	open, noTable, err := d.openSessionsNow(be16(q.Addr.Port()))
	if err != nil {
		return egresslog.Result{}, err
	}
	// After the table: a session that ends in between is found twice, not never.
	return d.egressLog.Find(ctx, q, open, noTable)
}

// openSessionsNow is the sessions in the table on the SNAT port p. noTable: there is no
// table, as before the first object is loaded.
func (d *Datapath) openSessionsNow(p [2]byte) (open []egresslog.Session, noTable bool, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.egressLog == nil {
		return nil, false, errors.New("this node does not record egress sessions (--egress-log-dir)")
	}
	coll := d.runningLocked()
	if coll == nil || coll.Maps["netdp_snat"] == nil {
		return nil, true, nil
	}
	d.useTableLocked(coll, false)
	m := coll.Maps["netdp_snat"]
	if err := sameSize[snatKey, snatVal](m); err != nil {
		return nil, false, fmt.Errorf("netdp_snat: %w", err)
	}
	var list []snatEntry
	var k snatKey
	var v snatVal
	it := m.Iterate()
	for it.Next(&k, &v) {
		if v.SNATPort == p {
			list = append(list, snatEntry{k, v})
		}
	}
	if err := it.Err(); err != nil {
		return nil, false, fmt.Errorf("netdp_snat: %w", err)
	}
	ss, err := d.sessionsLocked(coll, list)
	for i := range ss {
		ss[i].Open = true
	}
	return ss, false, err
}

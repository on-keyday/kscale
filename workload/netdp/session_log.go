package netdp

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/cilium/ebpf"

	"github.com/on-keyday/kscale/workload/egresslog"
)

// Whose an egress session was, for later (docs/egress-owner.md). The table
// netdp_snat is the record of the sessions that are not over, and it outlives the
// agent (pin.go). The agent writes a session to the egresslog.Log before it takes
// it out of the table, which only the agent does: the sweep when it has expired,
// and the functions here when its pod IP or the node's address passes on. So
// every entry of the table belongs to the pod that has its address now, or had it last (but recordMark).

// Option is an option of New and NewPinned.
type Option func(*Datapath)

// WithEgressLog records the egress sessions in l.
func WithEgressLog(l *egresslog.Log) Option { return func(d *Datapath) { d.egressLog = l } }

// recordMark is an entry of the table that is no session: its pod IP is 0.0.0.0, and it
// counts as expired since it was made. An agent that records nothing (an older
// one, or --egress-log-dir none) sweeps it with the sessions it removes, so when it is
// gone, sessions may be too.
var recordMark = snatKey{}

type snatEntry struct {
	k snatKey
	v snatVal
}

// openSessions sums up the sessions that a sweep leaves in the table.
type openSessions struct {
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
	return time.Duration(uint64(ticks)<<snatTickShift + now&(1<<snatTickShift-1)), true
}

// bootID names this boot of the node: map IDs start again with each.
func bootID() string {
	b, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	return strings.TrimSpace(string(b))
}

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

// recordTableLocked tells the log which table is in use, and the address the
// sessions in it leave from.
func (d *Datapath) recordTableLocked() {
	if d.egressLog == nil || d.coll == nil {
		return
	}
	if id := tableID(d.coll); id != "" {
		m := d.coll.Maps["netdp_snat"]
		var v snatVal
		marked := m.Lookup(recordMark, &v) == nil
		d.egressLog.UseTable(id, marked, time.Now())
		if now, err := ktimeCoarse(); !marked && err == nil {
			if err := m.Put(recordMark, snatVal{Seen: now - uint64(24*time.Hour)}); err != nil {
				d.logger.Warn("netdp: egress log: mark the session table", "error", err)
			}
		}
	}
	if ip := d.snat.SNATIP; ip != [4]byte{} {
		d.egressLog.SetAddr(netip.AddrFrom4(ip))
	}
}

// recordReplacedLocked records the sessions of the object that ran before d.coll,
// unless its table was carried over.
func (d *Datapath) recordReplacedLocked(prev *ebpf.Collection) {
	if d.egressLog == nil {
		return
	}
	if prev != nil && tableID(prev) != tableID(d.coll) {
		d.recordAllLocked(prev)
	}
	d.recordTableLocked()
}

// recordAllLocked records every session of coll, whose table is about to go.
func (d *Datapath) recordAllLocked(coll *ebpf.Collection) {
	if d.egressLog == nil || coll == nil || coll.Maps["netdp_snat"] == nil {
		return
	}
	err := d.endWhereLocked(coll, func(snatKey) bool { return true })
	if err != nil {
		// The table still counts as in use: the next one leaves a gap.
		d.logger.Warn("netdp: egress sessions not recorded", "error", err)
		return
	}
	d.egressLog.EndTable(tableID(coll), time.Now())
}

// recordSNATIPLocked ends the sessions that left from another address than the
// one the SNAT is about to use: no packet uses them again. The programs open no
// session until the caller has written the new address.
func (d *Datapath) recordSNATIPLocked() {
	if d.egressLog == nil || d.snat.SNATIP == [4]byte{} {
		return
	}
	if prev := d.egressLog.Addr(); prev.IsValid() && prev != netip.AddrFrom4(d.snat.SNATIP) {
		off := d.snat
		off.SNATIP = [4]byte{}
		if err := writeSNATCfg(d.coll, off); err != nil {
			d.logger.Warn("netdp: egress snat source", "error", err)
		}
		if err := d.endWhereLocked(d.coll, func(snatKey) bool { return true }); err != nil {
			d.logger.Warn("netdp: egress sessions from the previous address", "error", err)
		}
	}
	d.egressLog.SetAddr(netip.AddrFrom4(d.snat.SNATIP))
}

// recordOwnersLocked notes whose the pod IPs are, before SetEndpoints gives them
// to their pods. The sessions of an address that passes to another pod are recorded for
// the pod that had it, and ended: its veth is gone, so nothing uses them. An
// address that no pod has stays its last pod's.
func (d *Datapath) recordOwnersLocked(owners []egresslog.Owner) error {
	if d.egressLog == nil {
		return nil
	}
	passed := map[[4]byte]bool{}
	for _, o := range owners {
		if prev, ok := d.egressLog.Owner(o.PodIP); ok && prev != o {
			passed[o.PodIP.As4()] = true
		}
	}
	coll := d.runningLocked()
	var errs []error
	if len(passed) > 0 && coll != nil && coll.Maps["netdp_snat"] != nil {
		// Without a binding the address sends nothing.
		if m := coll.Maps["netdp_pod_veth"]; m != nil {
			for ip := range passed {
				if err := m.Delete(ip); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
					errs = append(errs, fmt.Errorf("netdp_pod_veth: %w", err))
				}
			}
		}
		if err := d.endWhereLocked(coll, func(k snatKey) bool { return passed[k.PodIP] }); err != nil {
			errs = append(errs, fmt.Errorf("egress sessions of a pod that is gone: %w", err))
		}
	}
	if err := d.egressLog.SetOwners(owners); err != nil {
		// No reason to hold the pods: a next agent that reads an older owner sees by
		// the veth that a session is not its (sessionsLocked).
		d.logger.Warn("netdp: egress log", "error", err)
	}
	return errors.Join(errs...)
}

// endWhereLocked records and removes the sessions of coll whose key is one match
// wants.
func (d *Datapath) endWhereLocked(coll *ebpf.Collection, match func(snatKey) bool) error {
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
	_, err := d.endSessionsLocked(coll, list, nil)
	return errors.Join(scanErr, err)
}

// endSessionsLocked records the sessions, then removes them from the table, and
// returns how many it removed. In this order an agent that dies in between
// records a session twice, not never. One that the pod used in between is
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
	return d.egressLog.Append(ss, time.Now())
}

// sessionsLocked is the entries as the log has them.
func (d *Datapath) sessionsLocked(coll *ebpf.Collection, list []snatEntry) ([]egresslog.Session, error) {
	ktime, err := ktimeCoarse()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	rev := coll.Maps["netdp_snat_rev"]
	out := make([]egresslog.Session, 0, len(list))
	for _, e := range list {
		k, v := e.k, e.v
		seen := time.Duration(max(int64(ktime-v.Seen), 0))
		s := egresslog.Session{
			Proto: k.Proto, PodPort: port(k.PodPort), Port: port(v.SNATPort),
			Remote: netip.AddrPortFrom(netip.AddrFrom4(k.RemoteIP), port(k.RemotePort)),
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
		s.Addr = d.egressLog.Addr()
		// The reservation, while it is this session's, says which veth it came
		// from and which address it left from. It says so also when the log could not
		// be told of the pod, or an object ran on that nobody drove.
		if rev != nil {
			for _, a := range d.egressLog.Addrs() {
				rk := snatRevKey{RemoteIP: k.RemoteIP, SNATIP: a.As4(), RemotePort: k.RemotePort, SNATPort: v.SNATPort, Proto: k.Proto}
				var rv snatRev
				if rev.Lookup(rk, &rv) != nil || rv.PodIP != k.PodIP || rv.PodPort != k.PodPort {
					continue
				}
				s.Addr = a
				if rv.Ifindex != s.Owner.Ifindex {
					s.Owner = egresslog.Owner{}
				}
				break
			}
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
		oldest = now.Add(-o.oldest)
	}
	if err := d.egressLog.Checkpoint(now, o.n, oldest); err != nil {
		d.logger.Warn("netdp: egress log", "error", err)
	}
}

// EgressSessions finds the sessions, open or over, that match q, and says what of
// that time is not known. An error when they are not recorded.
func (d *Datapath) EgressSessions(ctx context.Context, q egresslog.Query) (egresslog.Result, error) {
	open, err := d.openSessionsNow(be16(q.Addr.Port()))
	if err != nil {
		return egresslog.Result{}, err
	}
	// After the table: a session that ends in between is found twice, not never.
	return d.egressLog.Find(ctx, q, open)
}

// openSessionsNow is the sessions in the table on the SNAT port p.
func (d *Datapath) openSessionsNow(p [2]byte) ([]egresslog.Session, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.egressLog == nil {
		return nil, errors.New("this node does not record egress sessions (--egress-log-dir)")
	}
	coll := d.runningLocked()
	if coll == nil || coll.Maps["netdp_snat"] == nil {
		return nil, nil
	}
	d.recordTableLocked()
	m := coll.Maps["netdp_snat"]
	if err := sameSize[snatKey, snatVal](m); err != nil {
		return nil, fmt.Errorf("netdp_snat: %w", err)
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
		return nil, fmt.Errorf("netdp_snat: %w", err)
	}
	ss, err := d.sessionsLocked(coll, list)
	for i := range ss {
		ss[i].Open = true
	}
	return ss, err
}

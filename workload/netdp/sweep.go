package netdp

import (
	"errors"
	"fmt"
	"maps"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// SweepStats is what one SweepSNAT pass saw and did.
type SweepStats struct {
	Live       int // sessions still valid
	Expired    int // sessions removed
	Orphans    int // reservations removed (no session, or the session moved to another port)
	OverQuota  int // pods that may open no new session until the next sweep
	Learned    int // addresses learned from DNS answers still held
	Forgotten  int // those removed: expired, and no session uses them
	LearnFull  int // pods that hold as many of one family as they may
	SNATLoaded bool
}

// SweepSNAT removes the egress sessions that are over and the port reservations
// they leave behind, marks the pods over their session quota, and shares what is free
// of the table among the pods (snat_share.go). The session
// tables are plain hashes (an entry is never pushed out by others' traffic), so
// this sweep is what frees them; the datapath itself only takes over an expired
// port it happens to draw. It runs after every endpoint sync.
//
// It also removes the addresses learned from DNS answers that have expired and
// that no session uses (sweepLearned), the IDs of IPv6 addresses without a session
// (sweepRemote6), and what is old of the recorded drops
// (sweepDropsLocked), and keeps the SNAT ports reserved (snat_ports.go).
//
// An entry is checked again right before it is deleted: the datapath may have
// refreshed a session, or recorded the session of a reservation it had just
// made, since the scan.
func (d *Datapath) SweepSNAT() (SweepStats, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var st SweepStats
	if d.egressLog != nil {
		d.egressLog.Expire(time.Now())
	}
	d.reserveSNATPortsLocked(d.runningLocked())
	if d.coll == nil {
		d.forgetVethsLocked(nil)
		return st, nil
	}
	at := time.Now()
	now, err := ktimeCoarse()
	if err != nil {
		return st, err
	}
	var errs []error
	if err := d.sweepDropsLocked(now); err != nil {
		errs = append(errs, fmt.Errorf("sweep netdp_drops: %w", err))
	}
	fwd, rev, overQuota := d.coll.Maps["netdp_snat"], d.coll.Maps["netdp_snat_rev"], d.coll.Maps["netdp_snat_over"]
	if fwd == nil || rev == nil || overQuota == nil {
		d.snatUse = SNATUse{}
		return st, errors.Join(errs...) // an object built before egress SNAT
	}
	st.SNATLoaded = true
	d.recordTableLocked()
	expired := func(k snatKey, v snatVal) bool {
		return int64(now-v.Seen) >= int64(d.sessionTimeout(k.Proto, v.State))
	}

	type endpoint struct {
		pod, remote [4]byte
		port        [2]byte
		proto       uint8
	}
	opened, err := readOpened(d.coll) // before the scan, see shareSNATLocked
	if err != nil {
		errs = append(errs, err)
	}
	perPod := map[[4]byte]int{}
	perRemote := map[endpoint]int{} // on the ports for all
	sharedLo, sharedN := d.sharedSNATPortsLocked()
	perEndpoint := map[endpoint]int{}
	live := map[sessionEnd]bool{}
	inUse := func(k snatKey) {
		live[sessionEnd{k.PodIP, k.RemoteIP, k.RemotePort, k.Proto}] = true
		live[sessionEnd{k.PodIP, k.RemoteIP, [2]byte{}, k.Proto}] = true
	}
	used6 := map[[4]byte]bool{} // the IDs of IPv6 addresses in the table
	var stale []snatKey
	open := openSessions{at: at, now: now}
	var k snatKey
	var v snatVal
	it := fwd.Iterate()
	for it.Next(&k, &v) {
		if k == recordMark && d.egressLog != nil {
			continue
		}
		if isID6(k.RemoteIP) {
			used6[k.RemoteIP] = true
		}
		if expired(k, v) {
			stale = append(stale, k)
			continue
		}
		st.Live++
		open.add(v)
		perPod[k.PodIP]++
		perEndpoint[endpoint{k.PodIP, k.RemoteIP, k.RemotePort, k.Proto}]++
		if p := int(port(v.SNATPort)); p >= sharedLo && p < sharedLo+sharedN {
			perRemote[endpoint{remote: k.RemoteIP, port: k.RemotePort, proto: k.Proto}]++
		}
		inUse(k)
	}
	scanErr := it.Err()
	if scanErr != nil {
		errs = append(errs, fmt.Errorf("scan netdp_snat: %w", scanErr))
	}
	if d.afterScan != nil {
		d.afterScan()
	}
	goesOn := func(k snatKey, v snatVal) bool {
		if expired(k, v) {
			return false
		}
		open.add(v)
		inUse(k)
		return true
	}
	var over []snatEntry
	for _, k := range stale {
		if err := fwd.Lookup(k, &v); err == nil && !goesOn(k, v) {
			over = append(over, snatEntry{k, v})
		}
	}
	n, err := d.endSessionsLocked(d.coll, over, goesOn)
	st.Expired = n
	if err != nil {
		errs = append(errs, err)
	}
	if scanErr == nil {
		// Only after a whole scan: a session it missed would lose its address. And after
		// the second look at the sessions: one that goes on needs its address.
		// Before sweepRemote6: an address is found in the sessions by its ID.
		c, err := sweepLearned(d.coll, now, d.dnsCfg.PodMax, live)
		if err != nil {
			errs = append(errs, fmt.Errorf("sweep the learned addresses: %w", err))
		}
		st.Learned, st.Forgotten, st.LearnFull = c.held, c.removed, len(c.full)
		if err := sweepRemote6(d.coll, now, used6); err != nil {
			errs = append(errs, fmt.Errorf("sweep %s: %w", mapRemote6, err))
		}
	}
	d.checkpointLocked(open)
	// Before the pods get more room: one over its quota must not take of it.
	want := map[[4]byte]bool{}
	for pod, n := range perPod {
		if n > snatQuotaPod {
			want[pod] = true
		}
	}
	for e, n := range perEndpoint {
		if n > snatQuotaEndpoint {
			want[e.pod] = true
		}
	}
	st.OverQuota = len(want)
	overErr := syncSet(overQuota, want, uint8(1))
	if overErr != nil {
		errs = append(errs, fmt.Errorf("netdp_snat_over: %w", overErr))
	}
	if scanErr == nil && overErr == nil {
		held := maps.Clone(perPod)
		for _, k := range stale { // used again since the scan, or not removed
			if fwd.Lookup(k, &v) == nil {
				held[k.PodIP]++
			}
		}
		most := 0
		for _, n := range perRemote {
			most = max(most, n)
		}
		if err := d.shareSNATLocked(held, most, sharedN, opened); err != nil {
			errs = append(errs, err)
		}
	}

	// A reservation whose session is gone, or points at another port.
	orphan := func(rk snatRevKey, rv snatRev) bool {
		fk := snatKey{PodIP: rv.PodIP, RemoteIP: rk.RemoteIP, PodPort: rv.PodPort, RemotePort: rk.RemotePort, Proto: rk.Proto}
		var fv snatVal
		if err := fwd.Lookup(fk, &fv); err != nil {
			return true
		}
		return fv.SNATPort != rk.SNATPort
	}
	var orphans []snatRevKey
	var rk snatRevKey
	var rv snatRev
	rit := rev.Iterate()
	for rit.Next(&rk, &rv) {
		if orphan(rk, rv) {
			orphans = append(orphans, rk)
		}
	}
	if err := rit.Err(); err != nil {
		errs = append(errs, fmt.Errorf("scan netdp_snat_rev: %w", err))
	}
	for _, rk := range orphans {
		if err := rev.Lookup(rk, &rv); err != nil || !orphan(rk, rv) {
			continue
		}
		if err := rev.Delete(rk); err == nil {
			st.Orphans++
		} else if !errors.Is(err, ebpf.ErrKeyNotExist) {
			errs = append(errs, err)
		}
	}
	return st, errors.Join(errs...)
}

// sessionTimeout mirrors session_timeout in netdp.c.
func (d *Datapath) sessionTimeout(proto, state uint8) uint64 {
	switch {
	case state == snatReplied && proto == ipprotoTCP:
		return d.flow.TCPTimeoutNs
	case state == snatReplied:
		return d.flow.UDPTimeoutNs
	case proto == ipprotoTCP:
		return d.snat.TCPTransitoryNs
	default:
		return d.snat.UDPUnrepliedNs
	}
}

// ktimeCoarse reads the clock bpf_ktime_get_coarse_ns reads (CLOCK_MONOTONIC,
// coarse), so a session's stamp compares with it.
func ktimeCoarse() (uint64, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC_COARSE, &ts); err != nil {
		return 0, fmt.Errorf("netdp: clock: %w", err)
	}
	return uint64(ts.Nano()), nil
}

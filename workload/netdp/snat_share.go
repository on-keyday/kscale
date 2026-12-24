package netdp

import (
	"errors"
	"fmt"
	"maps"
	"time"

	"github.com/cilium/ebpf"
)

// The pods share one session table (netdp_snat). Of its size C, a small part is left
// out (snatSpare). Each of the P pods with egress has room of its own,
//
//	own = min(snatQuotaPod, C/2P)
//
// which no other pod can take, and the rest is for all: a pod that needs more than
// its own room takes from it, between two sweeps no more than it leaves there. So
// one pod alone gets half of what was free, k at once 1/(k+1) each, and the sweep then
// stops those over snatQuotaPod, before they get the rest. A pod that is the only one
// may take all. The programs decide this for each new session (snat_room in netdp.c);
// each sweep tells them how much there is, from the sessions it found. Without a sweep
// for snatLimitFor the limits lapse, and the pods have the table in common, first come,
// first served.
//
// Between two sweeps the programs know how many sessions were opened, not how many of
// them are over. So snatQuotaPod is not theirs to hold: a pod whose sessions come and go
// would be refused with far fewer. The sweep holds it (netdp_snat_over), from the
// sessions that are live; until then a pod may be beyond it, by what it gets of
// the shared part, but not at the cost of another pod's own room.
//
// When a pod with egress is added, the own room of each shrinks. What others hold beyond
// it by then is not taken away, so the new pod's room is only sure once enough of those
// sessions are over.

const (
	mapSNATLimit  = "netdp_snat_limit"
	mapSNATOpened = "netdp_snat_opened"
	mapSNATShared = "netdp_snat_shared"

	snatSharedOpened = uint32(0) // SNAT_SHARED_OPENED
	snatSharedMost   = uint32(1) // SNAT_SHARED_MOST
)

// snatLimit mirrors struct snat_limit.
type snatLimit struct {
	Own   uint64
	Valid uint64 // ktimeCoarse
}

// snatLimitFor is how long a limit holds without another sweep: many of the agent's
// converge intervals. Until it lapses the pods can together open what was left of the
// shared part, over 32000 sessions on a node where little of it is in use.
var snatLimitFor = 5 * time.Minute

// SNATUse is how full the egress session table was at the last sweep.
type SNATUse struct {
	Sessions, SessionsMax int
	// Shared is the sessions in the part for all pods, those of pods that are gone
	// included. Both 0 if the object knows no such part.
	Shared, SharedMax int
	// RemotePorts is the SNAT ports for all pods (snat_block.go) in use toward the remote
	// endpoint with the most.
	RemotePorts, RemotePortsMax int
	// PerContainer is the sessions of each pod with egress, by container.
	PerContainer map[string]int
}

// SNATUse returns the use of the session table; ok is false before the first sweep
// of a table.
func (d *Datapath) SNATUse() (use SNATUse, ok bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.coll == nil || d.snatUse.SessionsMax == 0 {
		return SNATUse{}, false
	}
	use = d.snatUse
	use.PerContainer = maps.Clone(use.PerContainer)
	return use, true
}

// snatShares splits a table for size sessions among pods.
func snatShares(size, pods int) (own, shared int) {
	size -= snatSpare(size)
	if pods == 0 {
		return 0, size
	}
	own = min(snatQuotaPod, size/(2*pods))
	return own, size - own*pods
}

// snatSpare is what no pod is given: the CPUs may each open one session beyond a
// limit, and a port reservation can outlive its session until the next sweep.
func snatSpare(size int) int { return (size + 63) / 64 }

// snatOpened is the sessions the programs have counted so far.
type snatOpened struct {
	pod    map[[4]byte]uint64
	shared uint64
}

// readOpened reads the counts; nil if the object has none.
func readOpened(coll *ebpf.Collection) (*snatOpened, error) {
	m, sh := coll.Maps[mapSNATOpened], coll.Maps[mapSNATShared]
	if m == nil || sh == nil || coll.Maps[mapSNATLimit] == nil {
		return nil, nil
	}
	o := &snatOpened{pod: map[[4]byte]uint64{}}
	var ip [4]byte
	var n uint64
	it := m.Iterate()
	for it.Next(&ip, &n) {
		o.pod[ip] = n
	}
	if err := errors.Join(it.Err(), sh.Lookup(snatSharedOpened, &o.shared)); err != nil {
		return nil, fmt.Errorf("sessions opened: %w", err)
	}
	return o, nil
}

// egressPodsLocked is the bound pods that may open egress sessions.
func (d *Datapath) egressPodsLocked() map[[4]byte]bool {
	pods := map[[4]byte]bool{}
	add := func(ip [4]byte) {
		if _, bound := d.podVeth[ip]; bound {
			pods[ip] = true
		}
	}
	for k := range d.egress {
		add(k.PodIP)
	}
	for k := range d.names {
		add(k.PodIP)
	}
	return pods
}

// shareSNATLocked notes how full the table is and tells the programs how many more
// sessions each pod may open. held is the sessions of each pod in the table, remote
// the most ports in use toward one remote endpoint, of the remoteMax for all pods, opened
// the counts from before held was scanned (nil: the object has none, or they could not
// be read): a session opened since is in the count or in held or in both, so the pods
// never get too much.
func (d *Datapath) shareSNATLocked(held map[[4]byte]int, remote, remoteMax int, opened *snatOpened) error {
	size := int(d.coll.Maps["netdp_snat"].MaxEntries())
	pods := d.egressPodsLocked()
	own, shared := snatShares(size, len(pods))
	use := SNATUse{SessionsMax: size, SharedMax: shared, PerContainer: map[string]int{},
		RemotePorts: remote, RemotePortsMax: remoteMax}
	for ip, n := range held {
		use.Sessions += n
		if !pods[ip] {
			use.Shared += n
		} else if n > own {
			use.Shared += n - own
		}
	}
	for ip := range pods {
		if p, ok := d.vethPod[d.podVeth[ip]]; ok {
			use.PerContainer[p.Name] = held[ip]
		}
	}
	if opened == nil {
		use.Shared, use.SharedMax = 0, 0
		d.snatUse = use
		return nil
	}
	d.snatUse = use
	now, err := ktimeCoarse()
	if err != nil {
		return err
	}

	limits, counts := d.coll.Maps[mapSNATLimit], d.coll.Maps[mapSNATOpened]
	left := uint64(max(0, shared-use.Shared))
	var alone uint64 // what the pod may take of it with nobody to leave any to
	if len(pods) == 1 {
		alone, left = left, 0
	}
	var errs []error
	want := make(map[[4]byte]snatLimit, len(pods))
	for ip := range pods {
		n := opened.pod[ip]
		want[ip] = snatLimit{
			Own:   n + uint64(max(0, own-held[ip])) + alone,
			Valid: now + uint64(snatLimitFor),
		}
		// The count before the limit: a limit without one would not hold.
		if _, ok := opened.pod[ip]; !ok {
			if err := counts.Update(ip, uint64(0), ebpf.UpdateNoExist); err != nil && !errors.Is(err, ebpf.ErrKeyExist) {
				errs = append(errs, fmt.Errorf("%s: %w", mapSNATOpened, err))
			}
		}
	}
	if err := d.coll.Maps[mapSNATShared].Put(snatSharedMost, opened.shared+left); err != nil {
		errs = append(errs, fmt.Errorf("%s: %w", mapSNATShared, err))
	}
	if err := syncMap(limits, want); err != nil {
		errs = append(errs, fmt.Errorf("%s: %w", mapSNATLimit, err))
	} else if err := pruneMap(counts, zeroOf(want)); err != nil {
		errs = append(errs, fmt.Errorf("%s: %w", mapSNATOpened, err))
	}
	return errors.Join(errs...)
}

// zeroOf has the keys of m, for pruneMap of a map with counts.
func zeroOf[K comparable, V any](m map[K]V) map[K]uint64 {
	out := make(map[K]uint64, len(m))
	for k := range m {
		out[k] = 0
	}
	return out
}

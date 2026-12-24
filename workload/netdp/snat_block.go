package netdp

import (
	"bytes"
	"slices"

	"github.com/cilium/ebpf"
)

// Toward one remote endpoint (address, port, protocol) the node has as many sessions as
// SNAT ports. Which ports a pod draws from is fixed, for every endpoint alike: a block of
// its own, and the ports after the blocks, which are for all. So a pod that opens
// many sessions to one endpoint leaves the others their blocks toward it, and
// neither the programs nor the sweep count for that: it holds between two sweeps and
// while the agent is down. The programs choose in snat_alloc (netdp.c).
//
// The blocks change when pods come and go. A session keeps its port, so a block is
// only all its pod's once the sessions that others had there are over.

const mapSNATPorts = "netdp_snat_ports"

// snatPorts mirrors struct snat_ports (host order).
type snatPorts struct {
	OwnLo, OwnN, SharedLo, SharedN uint16
}

// snatBlocks shares the ports lo-hi out among pods. At least half of them are for all.
// The size of a block changes only when the number of pods passes a power of two, and a
// pod keeps the place it has in prev if there is no gap to close: else each pod that
// comes or goes would move the blocks of the others.
func snatBlocks(lo, hi int, pods map[[4]byte]bool, prev map[[4]byte]snatPorts) map[[4]byte]snatPorts {
	size, places := hi-lo+1, 1
	for places < len(pods) {
		places *= 2
	}
	own := min(snatQuotaEndpoint, size/(2*places))
	taken := make([]bool, len(pods))
	place := make(map[[4]byte]int, len(pods))
	var rest [][4]byte
	for ip := range pods {
		if p := prev[ip]; p.OwnN > 0 && int(p.OwnLo) >= lo {
			if i := (int(p.OwnLo) - lo) / int(p.OwnN); i < len(pods) && !taken[i] {
				taken[i], place[ip] = true, i
				continue
			}
		}
		rest = append(rest, ip)
	}
	slices.SortFunc(rest, func(a, b [4]byte) int { return bytes.Compare(a[:], b[:]) })
	for _, ip := range rest {
		i := slices.Index(taken, false)
		taken[i], place[ip] = true, i
	}
	shared := lo + own*len(pods)
	out := make(map[[4]byte]snatPorts, len(pods))
	for ip, i := range place {
		out[ip] = snatPorts{
			OwnLo: uint16(lo + own*i), OwnN: uint16(own),
			SharedLo: uint16(shared), SharedN: uint16(hi - shared + 1),
		}
	}
	return out
}

// syncSNATPortsLocked shares the SNAT ports out among the pods that have egress now. An
// object from before the blocks lets every pod draw from all ports.
func (d *Datapath) syncSNATPortsLocked(coll *ebpf.Collection) error {
	d.snatBlocks = snatBlocks(int(d.snat.PortLo), int(d.snat.PortHi), d.egressPodsLocked(), d.snatBlocks)
	m := coll.Maps[mapSNATPorts]
	if m == nil {
		return nil
	}
	return syncMap(m, d.snatBlocks)
}

// sharedSNATPortsLocked is the range of ports that every pod draws from.
func (d *Datapath) sharedSNATPortsLocked() (lo, n int) {
	if d.coll != nil && d.coll.Maps[mapSNATPorts] != nil {
		for _, b := range d.snatBlocks { // the same in each
			return int(b.SharedLo), int(b.SharedN)
		}
	}
	return int(d.snat.PortLo), int(d.snat.PortHi) - int(d.snat.PortLo) + 1
}

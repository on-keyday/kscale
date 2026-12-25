package l4lbdrv

import (
	"fmt"

	"github.com/cilium/ebpf"
)

// PathProbeTag is what the echo data of this node's path probes begins with
// (l4lb/pathprobe). By it the program tells their answers, which come from the VIP, from
// packets that forge the VIP as their source. Zero: there are no probes.
type PathProbeTag [PATH_PROBE_TAG_SIZE]byte

const (
	pathProbeTagMapName   = "path_probe_tag_map"
	pathProbeReplyMapName = "path_probe_reply_map"
)

// standInPathProbeMaps adds unused path probe maps to a spec whose object predates them
// (such an object counts the answers per source, as ICMP from the VIP); it reports
// whether it had to.
func standInPathProbeMaps(spec *ebpf.CollectionSpec) (missing bool) {
	for _, m := range []*ebpf.MapSpec{
		{Name: pathProbeTagMapName, Type: ebpf.Array, ValueSize: PATH_PROBE_TAG_SIZE},
		{Name: pathProbeReplyMapName, Type: ebpf.PerCPUArray, ValueSize: 8},
	} {
		if _, ok := spec.Maps[m.Name]; ok {
			continue
		}
		missing = true
		spec.Maps[m.Name] = m
		m.Name, m.KeySize, m.MaxEntries = "probe_standin", 4, 1 // kernel object names are at most 15 bytes
	}
	return missing
}

// syncPathProbeTag programs cfg.PathProbeTag.
func (lb *L4LB) syncPathProbeTag() error {
	if err := lb.bindings.PathProbeTag.Put(uint32(0), lb.cfg.PathProbeTag); err != nil {
		return fmt.Errorf("program the path probe tag: %w", err)
	}
	return nil
}

// PathProbeReplies returns how many answers to this node's path probes the program has
// seen since this driver's maps were created (summed over CPUs). Zero with an lb.o that
// predates the count.
func (lb *L4LB) PathProbeReplies() (uint64, error) {
	n, err := sumPerCPUSlot(lb.bindings.PathProbeReply, 0)
	if err != nil {
		return 0, fmt.Errorf("path probe reply count: %w", err)
	}
	return n, nil
}

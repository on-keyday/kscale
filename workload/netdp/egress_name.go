package netdp

import (
	"errors"
	"fmt"
	"hash/fnv"
	"strings"
	"time"

	"github.com/cilium/ebpf"

	"github.com/on-keyday/kscale/workload"
)

// Egress by DNS name (workload.EgressRule with a Name). The datapath reads the
// answers of the DNS servers a pod's declaration trusts as they come back
// through the egress SNAT, and allows the pod the addresses in them for a time
// (dns_learn in netdp.c). This file keeps what it reads that from, the declared
// names and servers, and removes what it learned for a declaration that is gone;
// SweepSNAT removes what has expired.

// egressNameKey mirrors struct egress_name_key: Name is the name in wire format,
// lower case, zero padded.
type egressNameKey struct {
	PodIP    [4]byte
	Wildcard uint32
	Name     [256]byte
}

type egressNameRule struct {
	Port  [2]byte
	Proto uint8
	Pad   uint8
}

// egressName mirrors struct egress_name.
type egressName struct {
	Owner uint64
	N     uint32
	Pad   uint32
	R     [workload.MaxEgressRulesPerName]egressNameRule
}

type egressDNSKey struct {
	PodIP    [4]byte
	ServerIP [4]byte
}

type learnedKey struct {
	PodIP [4]byte
	Dst   [4]byte
	Port  [2]byte
	Proto uint8
	Pad   uint8
}

type learnedVal struct {
	Expires  uint64
	Owner    uint64
	ServerIP [4]byte
	Pad      uint32
}

// dnsCfg mirrors struct dns_cfg.
type dnsCfg struct {
	MinTTLNs uint64
	MaxTTLNs uint64
	PodMax   uint32
	Marked   uint32 // 1: egressAllowTrusted is on the allows of the trusted servers
}

// How long an address in an answer is allowed: its TTL, but at least a minute,
// because a pod dials a little after it asked and a caching server hands out
// what is left of a TTL, down to 0; and at most a day, whatever the zone says.
// A pod holds at most PodMax learned entries of the 32768 in the table.
var defaultDNSCfg = dnsCfg{
	MinTTLNs: uint64(time.Minute.Nanoseconds()),
	MaxTTLNs: uint64((24 * time.Hour).Nanoseconds()),
	PodMax:   1024,
	Marked:   1,
}

// egressAllowTrusted is EGRESS_ALLOW_TRUSTED: on the allow of UDP port 53 of a DNS server
// that the pod's declaration trusts. Without it the datapath believes nothing the server
// says or has said. An agent from before egress by name, which knows neither the names
// nor what was learned in the maps it takes over, writes the allows without it.
const egressAllowTrusted = 0x80

const (
	egressNamesMax = 4096 // netdp_egress_names
	egressDNSMax   = 4096 // netdp_egress_dns
)

const (
	mapNames    = "netdp_egress_names"
	mapDNS      = "netdp_egress_dns"
	mapDNSCfg   = "netdp_dns_cfg"
	mapLearned  = "netdp_egress_learned"
	mapLearnedN = "netdp_egress_learned_n"
)

// egressOwner identifies a declared name in the learned entries. It only has to
// differ between the names of one pod.
func egressOwner(name string) uint64 {
	h := fnv.New64a()
	h.Write([]byte(name))
	return h.Sum64()
}

// nameKey is the map key of a declared name ("api.example.com",
// "*.example.com"), which workload.ParseEgress has checked.
func nameKey(podIP [4]byte, name string) (egressNameKey, error) {
	k := egressNameKey{PodIP: podIP}
	base, wildcard := strings.CutPrefix(name, "*.")
	if wildcard {
		k.Wildcard = 1
	}
	if len(base) == 0 || len(base) > 253 {
		return k, fmt.Errorf("bad name %q", name)
	}
	i := 0
	for _, l := range strings.Split(base, ".") {
		if len(l) == 0 || len(l) > 63 {
			return k, fmt.Errorf("bad name %q", name)
		}
		k.Name[i] = byte(len(l))
		i += 1 + copy(k.Name[i+1:], l)
	}
	return k, nil
}

// claimNames adds one endpoint's declared names and trusted DNS servers to the
// desired maps: all of them, or, when they would overflow a map, none (reported).
func claimNames(names map[egressNameKey]egressName, dns map[egressDNSKey]bool, name string, podIP [4]byte, rules []workload.EgressRule) error {
	addDNS := map[egressDNSKey]bool{}
	for _, r := range rules {
		if r.Proto == workload.EgressDNS {
			addDNS[egressDNSKey{PodIP: podIP, ServerIP: r.Prefix.Addr().As4()}] = true
		}
	}
	addNames := map[egressNameKey]egressName{}
	for n, rs := range workload.EgressNameRules(rules) {
		k, err := nameKey(podIP, n)
		if err != nil {
			return fmt.Errorf("%s: egress: %w", name, err)
		}
		v := egressName{Owner: egressOwner(n)}
		if len(rs) > len(v.R) {
			return fmt.Errorf("%s: egress: %s is allowed on %d proto:port, at most %d", name, n, len(rs), len(v.R))
		}
		for i, r := range rs {
			proto, err := protoNumber(r.Proto)
			if err != nil {
				return fmt.Errorf("%s: egress %v: %w", name, r, err)
			}
			v.R[i] = egressNameRule{Port: be16(r.Port), Proto: proto}
		}
		v.N = uint32(len(rs))
		addNames[k] = v
	}
	if len(names)+len(addNames) > egressNamesMax || len(dns)+len(addDNS) > egressDNSMax {
		return fmt.Errorf("%s: %d egress names and %d DNS servers do not fit (the datapath holds %d and %d, %d and %d in use)",
			name, len(addNames), len(addDNS), egressNamesMax, egressDNSMax, len(names), len(dns))
	}
	for k, v := range addNames {
		names[k] = v
	}
	for k := range addDNS {
		dns[k] = true
	}
	return nil
}

// hasNames reports whether coll can learn addresses from DNS answers (an object
// built before that cannot).
func hasNames(coll *ebpf.Collection) bool {
	for _, m := range []string{mapNames, mapDNS, mapDNSCfg, mapLearned, mapLearnedN} {
		if coll.Maps[m] == nil {
			return false
		}
	}
	return true
}

// syncNames fills the declared names, the trusted DNS servers and the bounds on
// what is learned. On an object that cannot learn, declared names are reported:
// the pods reach nothing by name on it.
func syncNames(coll *ebpf.Collection, names map[egressNameKey]egressName, dns map[egressDNSKey]bool, cfg dnsCfg) error {
	if !hasNames(coll) {
		if len(names) > 0 {
			return fmt.Errorf("netdp: %d egress names declared, but the loaded object was built before them: nothing is reachable by name", len(names))
		}
		return nil
	}
	return errors.Join(
		coll.Maps[mapDNSCfg].Put(uint32(0), cfg),
		syncMap(coll.Maps[mapNames], names),
		syncSet(coll.Maps[mapDNS], dns, uint8(1)))
}

// fillNames is syncNames for an object about to be loaded. One that cannot learn
// is loaded all the same, as one built before any other map is.
func (d *Datapath) fillNames(coll *ebpf.Collection) error {
	if !hasNames(coll) {
		if len(d.names) > 0 {
			d.logger.Warn("netdp: the object was built before egress by DNS name: nothing is reachable by name", "names", len(d.names))
		}
		return nil
	}
	return syncNames(coll, d.names, d.dns, d.dnsCfg)
}

// keepAbsent is how long what a pod learned outlives the pod's binding.
const keepAbsent = 5 * time.Minute

// pruneNamesLocked deletes from the loaded object the names and DNS servers that are
// not declared any more, then what was learned through a name (or on a proto and
// port of it) or from a server that is not: an allow goes with its declaration,
// and the sessions on it with the allow. An entry remembers one name and one
// server, those of the answer that lasts longest. When that name goes, so does the
// entry, also if a wildcard that stays would cover it: the pod's next lookup
// brings the address back.
//
// What a pod that is not in podVeth learned is kept for a while (keepAbsent): a
// pod is left out of a sync when its status could not be read, and a declared
// allow comes back with the next one, but a learned address only with the pod's
// next lookup. Nothing passes meanwhile, since the pod has no veth. Another pod
// that gets its IP keeps of it only what it declares itself.
func (d *Datapath) pruneNamesLocked(coll *ebpf.Collection) error {
	names, dns := d.names, d.dns
	if !hasNames(coll) {
		return nil
	}
	// These first, so that nothing is learned for them behind the scan.
	if err := errors.Join(pruneChanged(coll.Maps[mapNames], names), pruneDNS(coll.Maps[mapDNS], dns)); err != nil {
		return err
	}
	type rule struct {
		pod   [4]byte
		port  [2]byte
		proto uint8
		owner uint64
	}
	declared := map[rule]bool{}
	for k, v := range names {
		for _, r := range v.R[:min(int(v.N), len(v.R))] {
			declared[rule{k.PodIP, r.Port, r.Proto, v.Owner}] = true
		}
	}
	now := time.Now()
	absent := map[[4]byte]time.Time{} // since when, for the pods still absent
	keep := func(pod [4]byte) bool {
		if _, here := d.podVeth[pod]; here {
			return false
		}
		since, ok := d.absent[pod]
		if !ok {
			since = now
		}
		absent[pod] = since
		return now.Sub(since) < keepAbsent
	}
	m := coll.Maps[mapLearned]
	var gone []learnedKey
	var k learnedKey
	var v learnedVal
	it := m.Iterate()
	for it.Next(&k, &v) {
		ok := declared[rule{k.PodIP, k.Port, k.Proto, v.Owner}] && dns[egressDNSKey{PodIP: k.PodIP, ServerIP: v.ServerIP}]
		if !ok && !keep(k.PodIP) {
			gone = append(gone, k)
		}
	}
	d.absent = absent
	errs := []error{it.Err()}
	for _, k := range gone {
		if err := m.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			errs = append(errs, err)
		}
	}
	return notWithdrawn(errors.Join(errs...))
}

// pruneChanged is pruneMap that also writes the new rules of a name that stays:
// one that is gone must not be learned for any more, and deleting the entry until
// syncNames writes it would lose the answers that come in between.
func pruneChanged(m *ebpf.Map, want map[egressNameKey]egressName) error {
	if err := pruneMap(m, want); err != nil {
		return err
	}
	var errs []error
	for k, v := range want {
		if err := m.Update(k, v, ebpf.UpdateExist); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			errs = append(errs, err)
		}
	}
	return notWithdrawn(errors.Join(errs...))
}

func pruneDNS(m *ebpf.Map, want map[egressDNSKey]bool) error {
	vals := make(map[egressDNSKey]uint8, len(want))
	for k := range want {
		vals[k] = 1
	}
	return pruneMap(m, vals)
}

// sessionEnd is a remote endpoint a pod has a live egress session to, as the
// learned entries are keyed; port 0 stands for every port.
type sessionEnd struct {
	pod, dst [4]byte
	port     [2]byte
	proto    uint8
}

// learnedGrace is how long the sweep leaves an expired address. The datapath looks at
// the address first and records the session after it: one opened in the last moment may
// be recorded behind the scan that found the live ones. An expired address opens nothing.
const learnedGrace = time.Second

// sweepLearned removes the learned addresses that have expired (learnedGrace ago) and that no live
// session uses (an established connection outlives the TTL of the answer that
// allowed it), and recounts what each pod holds (full: how many pods hold podMax
// and learn nothing more). live are the ends of the
// sessions seen since now, which was read before them.
func sweepLearned(coll *ebpf.Collection, now uint64, podMax uint32, live map[sessionEnd]bool) (held, removed, full int, err error) {
	if !hasNames(coll) {
		return 0, 0, 0, nil
	}
	m := coll.Maps[mapLearned]
	expired := func(v learnedVal) bool { return int64(now-v.Expires) >= int64(learnedGrace) }
	perPod := map[[4]byte]uint32{}
	var stale []learnedKey
	var k learnedKey
	var v learnedVal
	it := m.Iterate()
	for it.Next(&k, &v) {
		if expired(v) && !live[sessionEnd{k.PodIP, k.Dst, k.Port, k.Proto}] {
			stale = append(stale, k)
			continue
		}
		held++
		perPod[k.PodIP]++
	}
	errs := []error{it.Err()}
	for _, k := range stale {
		// Taken out and looked at in one step: an answer may have renewed it
		// since the scan. Then it goes back, unless a later one was faster.
		if err := m.LookupAndDelete(k, &v); err != nil {
			if !errors.Is(err, ebpf.ErrKeyNotExist) {
				errs = append(errs, err)
			}
			continue
		}
		if expired(v) {
			removed++
			continue
		}
		if err := m.Update(k, v, ebpf.UpdateNoExist); err != nil && !errors.Is(err, ebpf.ErrKeyExist) {
			errs = append(errs, err)
		}
		held++
		perPod[k.PodIP]++
	}
	// What the datapath added since the scan is not in the count; the next sweep
	// has it.
	if it.Err() == nil {
		errs = append(errs, syncMap(coll.Maps[mapLearnedN], perPod))
	}
	for _, n := range perPod {
		if n >= podMax {
			full++
		}
	}
	return held, removed, full, errors.Join(errs...)
}

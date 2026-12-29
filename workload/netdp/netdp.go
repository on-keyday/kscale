// Package netdp is the workload node's eBPF datapath (the userspace half of
// workload/netdp/c/netdp.c): it attaches the ingress program to the bound NIC and
// the egress program to each pod's host-side veth (tcx), and keeps the maps in
// step with what the agent learns — the VIP (UpdateVip), the l4lb fronts allowed
// to send IPIP (UpdateRemote), and the pod endpoints with their ports and
// egress allows (the workload engine). A pod's declared egress leaves SNATed to
// the bound NIC's address; a pod reaches another pod only on a peer port that
// pod declared for it, at the pods' gateway address, on this node or, in IPIP
// or WireGuard (RequireEncryption) between the two nodes, on another
// (SetRemoteEndpoints); everything else a pod
// starts is dropped. It runs in workloadagent, non-root, with CAP_BPF +
// CAP_NET_ADMIN; it never enters a pod netns (the CNI plugin wired that), so it
// needs no CAP_SYS_ADMIN.
//
// The Datapath keeps that desired state itself, independent of any loaded
// object, so the object can arrive late and be replaced at runtime
// (dp_object slot "netdp", or the older workload_netdp_object): LoadObject builds
// the new collection, refills its maps from the state, then swaps the programs
// under the existing tcx links. Unload drops the object but keeps every pod's
// egress closed (a built-in program that passes only ARP), so taking the object
// away never opens the pods' egress.
// See notes/ai/2026_09_25_workload_pod_netns_ebpf_design.md.
package netdp

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/on-keyday/kscale/internal/ebpfobj"
	"github.com/on-keyday/kscale/workload"
	"github.com/on-keyday/kscale/workload/egresslog"
	"github.com/on-keyday/kscale/workload/netdp/netdpmetrics"
	"github.com/on-keyday/kscale/workload/podnet"
)

// Go mirrors of the C map types. Network-order fields are byte arrays so the
// host's endianness never enters into it.
type config struct {
	VIP        [4]byte
	NICIfindex uint32
}

type portKey struct {
	Proto uint8
	Pad   uint8
	Port  [2]byte
}

type podDest struct {
	Ifindex uint32
	PodIP   [4]byte
	PodMAC  [6]byte
	HostMAC [6]byte
}

type outKey struct {
	PodIP [4]byte
	Proto uint8
	Pad   uint8
	Port  [2]byte
}

// flowCfg mirrors struct flow_cfg: how long after the client's last packet the
// pod may still answer it.
type flowCfg struct {
	TCPTimeoutNs uint64
	UDPTimeoutNs uint64
}

// Default flow timeouts. A reply after the client has been silent this long is
// dropped, so they must outlast the longest silence a working flow has:
//   - TCP: 2h4m, the established idle timeout NATs keep (RFC 5382 REQ-5): a
//     server's keepalive probe (Linux default after 2h) still gets out, and its
//     ACK refreshes the flow.
//   - UDP: 5m, the mapping timeout RFC 4787 REQ-5 recommends. QUIC closes a
//     connection whose peer is silent past max_idle_timeout (typically well
//     under that), so no live QUIC flow is cut.
var defaultFlowCfg = flowCfg{
	TCPTimeoutNs: uint64((2*time.Hour + 4*time.Minute).Nanoseconds()),
	UDPTimeoutNs: uint64((5 * time.Minute).Nanoseconds()),
}

// egressAllowKey mirrors struct egress_allow_key (an LPM trie key: Prefixlen
// is host order and counts the bits after it that must match).
type egressAllowKey struct {
	Prefixlen uint32
	PodIP     [4]byte
	Proto     uint8
	Pad       uint8
	Port      [2]byte // 0 = every port
	Dst       [4]byte
}

// egressAllowFixedBits is the pod IP, proto and port part of an allow key,
// always matched whole.
const egressAllowFixedBits = 64

// egressAllowMax is netdp_egress_allow's max_entries.
const egressAllowMax = 8192

type egressExceptKey struct {
	Prefixlen uint32
	Dst       [4]byte
}

type egressExcept struct {
	Hard uint8
	Bits uint8
}

// snatCfg mirrors struct snat_cfg: the egress SNAT source (network order), its
// source port range (host order) and the timeouts of sessions that are not
// established.
type snatCfg struct {
	SNATIP          [4]byte
	PortLo          uint16
	PortHi          uint16
	TCPTransitoryNs uint64
	UDPUnrepliedNs  uint64
}

// Timeouts of egress sessions that are not established (established ones use
// flowCfg): a TCP session before its first reply or once a FIN or RST was
// seen, 4m (RFC 5382 REQ-5, the transitory idle timeout); a UDP session before
// its first reply, 2m (RFC 4787 REQ-5, the least a mapping may live).
const (
	defaultTCPTransitory = 4 * time.Minute
	defaultUDPUnreplied  = 2 * time.Minute
)

// snatKey, snatVal, snatRevKey and snatRev mirror the egress session tables
// (netdp_snat, netdp_snat_rev), for the sweep.
type snatKey struct {
	PodIP      [4]byte
	RemoteIP   [4]byte
	PodPort    [2]byte
	RemotePort [2]byte
	Proto      uint8
	Pad        [3]byte
}

type snatVal struct {
	Seen     uint64
	SNATPort [2]byte
	State    uint8
	Moved    uint8
	Created  uint32 // in ticks of 1<<snatTickShift ns (0: not known)
}

const (
	snatNew     = 0 // SNAT_NEW
	snatReplied = 1 // SNAT_REPLIED

	snatTickShift = 26 // SNAT_TICK_SHIFT
	// flowRefresh is FLOW_REFRESH_NS: the pod may have sent this long after Seen.
	flowRefresh = time.Second
)

type snatRevKey struct {
	RemoteIP   [4]byte
	SNATIP     [4]byte
	RemotePort [2]byte
	SNATPort   [2]byte
	Proto      uint8
	Pad        [3]byte
}

type snatRev struct {
	PodIP   [4]byte
	Ifindex uint32
	PodPort [2]byte
	PodMAC  [6]byte
	HostMAC [6]byte
	Pad     [2]byte
}

// Egress session quotas, enforced by the sweep (netdp_snat_over): a pod over
// either opens no new session until it is back under. How the pods share the table and,
// toward one remote endpoint, the SNAT ports, also between sweeps, is in snat_share.go and
// snat_block.go.
var (
	snatQuotaPod      = 4096
	snatQuotaEndpoint = 1024
)

// Default egress SNAT source port range: above the kernel's default
// ip_local_port_range (32768-60999), so a reply to the node's own sockets and
// a reply to a pod's session never carry the same destination port. For a node
// with another range see snat_ports.go. (A reply is matched on its whole 4-tuple
// as well, so an overlap would have to repeat the remote endpoint too to mix them
// up.)
const (
	defaultSNATPortLo = 61000
	defaultSNATPortHi = 65535
)

// egressExceptMap is the IPv4 ranges of workload.EgressExcepts as netdp_egress_except
// holds them.
func egressExceptMap() map[egressExceptKey]egressExcept {
	out := map[egressExceptKey]egressExcept{}
	for p, e := range builtinExcepts() {
		if p.Addr().Is4() {
			out[egressExceptKey{Prefixlen: uint32(p.Bits()), Dst: p.Addr().As4()}] = e
		}
	}
	return out
}

// builtinExcepts is workload.EgressExcepts by range. A range inside a hard range is hard
// too: the datapath reads only the longest matching range.
func builtinExcepts() map[netip.Prefix]egressExcept {
	out := map[netip.Prefix]egressExcept{}
	for _, r := range workload.EgressExcepts {
		hard := r.Hard
		for _, o := range workload.EgressExcepts {
			if o.Hard && o.Prefix.Bits() <= r.Prefix.Bits() && o.Prefix.Contains(r.Prefix.Addr()) {
				hard = true
			}
		}
		e := egressExcept{Bits: uint8(r.Prefix.Bits())}
		if hard {
			e.Hard = 1
		}
		out[r.Prefix.Masked()] = e
	}
	return out
}

// peerAllowKey mirrors struct peer_allow_key: the pod at SrcIP may reach the
// peer port (Proto, Port) that the pod at DstIP owns.
type peerAllowKey struct {
	SrcIP [4]byte
	DstIP [4]byte
	Proto uint8
	Pad   uint8
	Port  [2]byte
}

// Sizes of netdp_peer_ports and netdp_peer_allow.
const (
	peerPortsMax = 1024
	peerAllowMax = 8192
)

// Sizes of netdp_xpeer_ports (peer ports whose owner runs on another node) and
// netdp_xpeer_pods (the pods of other nodes, by pod IP, with their node).
const (
	xpeerPortsMax = 1024
	xpeerPodsMax  = 4096
)

const (
	ipprotoTCP = 6
	ipprotoUDP = 17
)

// protoNumber maps a workload.Port protocol to its IP protocol number, the
// value the map keys carry.
func protoNumber(p string) (uint8, error) {
	switch p {
	case "tcp":
		return ipprotoTCP, nil
	case "udp":
		return ipprotoUDP, nil
	}
	return 0, fmt.Errorf("unsupported protocol %q", p)
}

// Counter names, in the C enum's order.
var counterNames = []string{"in_steered", "in_not_lb_src", "in_no_port", "in_err", "out_snat", "out_err", "out_local", "out_denied", "out_no_flow",
	"out_egress", "out_egress_full", "in_egress", "in_egress_stale", "peer_out", "peer_reply",
	"in_egress_icmp", "in_egress_icmp_stale", "xpeer_out", "xpeer_reply", "xpeer_in", "xpeer_in_reply", "xpeer_in_denied", "xpeer_too_big",
	"in_vip_icmp", "in_vip_icmp_stale", "dns_learned", "dns_refused", "dns_full", "out_egress_expired", "in_no_pod_ip6", "drop_unrecorded",
	"out_egress_lapsed", "dns_truncated"}

type Datapath struct {
	logger *slog.Logger

	mu sync.Mutex

	// Desired state, kept whether or not an object is loaded.
	cfg    config
	vip6   [16]byte // the IPv6 VIP (netdp_vip6; zero: none)
	flow   flowCfg
	nic    string
	lbSrcs map[[4]byte]bool
	in     map[portKey]podDest
	out    map[outKey]bool
	local  map[outKey]bool // local_ports replies the egress program lets through
	// localAddrs are the node's own IPv4 addresses: local_ports replies may
	// only be addressed to them.
	localAddrs map[[4]byte]bool
	// podVeth binds each pod IP to its host veth's ifindex: the egress program
	// accepts that IP as a source only on that veth.
	podVeth map[[4]byte]uint32
	veths   map[string]int // host veth name -> ifindex
	// gates are the pods, by host veth name, that only gateUID, the agent's user, may
	// have connections to from the node (localgate.go).
	gates   map[string]*localGate
	gateUID uint32
	// gateErr says, by host veth name, why a pod that needs a gate has none: its
	// local_ports are not in local.
	gateErr map[string]error
	// vethPod is the endpoint of each host veth, by ifindex, also of one that is
	// gone while a recorded drop came in on it (sweepDropsLocked).
	vethPod map[uint32]vethPod
	// dropsForgotten counts the packets of the entries that the sweep removed to
	// make room.
	dropsForgotten uint64
	// podIP6 is the IPv6 address of each pod that has one, by its pod IP
	// (netdp_pod_ip6).
	podIP6 map[[4]byte][16]byte
	// egress holds every pod's egress allows (netdp_egress_allow).
	egress map[egressAllowKey]uint8
	// egress6 is egress for the IPv6 destinations (netdp_egress_allow6), snat6 the source
	// they are reached from. localAddrs6 are the node's own IPv6 addresses, but for
	// those that no declaration opens (never6), nets6 the networks it is on (nil: not known); egress6.go.
	egress6     map[egressAllow6Key]uint8
	snat6       snat6Cfg
	localAddrs6 map[[16]byte]bool
	nets6       []netip.Prefix
	// maxAge is how old the declarations may be for a pod's egress, in
	// nanoseconds (netdp_egress_max_age; no entry: no limit), confirmed when the
	// control plane last confirmed them (netdp_confirmed; BootTime, 0: never).
	maxAge    map[[4]byte]uint64
	confirmed uint64
	// names are the DNS names the pods may reach (netdp_egress_names), dns the
	// servers whose answers give their addresses (netdp_egress_dns), dnsCfg the
	// bounds on what is learned (egress_name.go).
	names  map[egressNameKey]egressName
	dns    map[egressDNSKey]bool
	dnsCfg dnsCfg
	// absent: since when a pod that had learned addresses has had no binding.
	absent map[[4]byte]time.Time
	// peerIn is who owns each peer port (netdp_peer_ports), peerAllow who may
	// reach it (netdp_peer_allow).
	peerIn    map[portKey]podDest
	peerAllow map[peerAllowKey]bool
	// xpeerIn is who owns each peer port that runs on another node
	// (netdp_xpeer_ports), xpeerPods where each pod of another node runs
	// (netdp_xpeer_pods). Both follow from the declarations below.
	xpeerIn   map[portKey][4]byte
	xpeerPods map[[4]byte][4]byte
	// peerClaims and peerIPOf are the last SetEndpoints' peer_ports
	// declarations and pod IPs, remote the last SetRemoteEndpoints: the peer
	// maps are made from the three whenever one of them changes.
	peerClaims []peerClaim
	peerIPOf   map[string][4]byte
	remote     []workload.RemoteEndpoint
	// egressErr is why an endpoint's egress allows were left out of the last
	// SetEndpoints, by host veth name (PodReady).
	egressErr map[string]error
	// mapsErr is the last failure to write the pods' bindings and egress
	// allows into the loaded object (netdp_pod_veth, netdp_egress_allow and
	// the prune before them; nil after a clean write; PodReady). The port
	// maps are not in it: one pod's ports overflowing a map must not hold
	// every other pod of the node.
	mapsErr error
	// snat is the egress SNAT source and port range; SNATIP follows the bound
	// NIC's primary IPv4 address (zero: no egress SNAT).
	snat snatCfg
	// snatBlocks is the SNAT ports of each pod with egress (snat_block.go).
	snatBlocks map[[4]byte]snatPorts
	// snatUse is how full the session table was at the last sweep.
	snatUse SNATUse
	// snatPortsOpen is how many SNAT ports the kernel may still give to the node's
	// own sockets, snatPortsErr why, as last logged (snat_ports.go).
	snatPortsOpen int
	snatPortsErr  string
	// xcfg is how packets between nodes travel (wg.go): IPIP, or only the
	// WireGuard device, listening on UDP port wgPort with the public key wgKey.
	xcfg   xpeerConfig
	wgPort uint16
	wgKey  workload.NodeKey

	// Loaded object (nil until LoadObject and after Unload) and its attachments.
	coll      *ebpf.Collection
	object    string
	objectSum string // hex SHA-256 of the object ("": taken over from pins)
	nicLink   link.Link
	vethLinks map[string]link.Link // host veth name -> egress tcx link
	vethIdx   map[string]int       // host veth name -> ifindex its link is attached to
	// fence is the egress program while no object is loaded after Unload (nil
	// before the first Unload and while an object is loaded).
	fence *ebpf.Program
	// nicIdx is the ifindex nicLink is attached to.
	nicIdx uint32
	// wgLink is netdp_wg_ingress on the WireGuard device (ifindex wgIdx). It
	// exists only while encryption is required.
	wgLink link.Link
	wgIdx  uint32

	// pinDir is where the links, programs and maps are pinned ("": nowhere;
	// pin.go), pins what this process pinned or took over there, by path.
	pinDir string
	pins   map[string]pinner
	// frozen is a pinned datapath taken over whose state this agent could not
	// read back (NewPinned): its links run its programs until LoadObject or
	// Unload, which use it to carry its flow tables and to put its programs
	// back on a failed swap. nil otherwise.
	frozen *ebpf.Collection
	// adoptedPeers: the peer maps were read back from a pinned datapath and
	// no SetEndpoints has run since, so the declarations they came from are
	// not known: SetRemoteEndpoints must not rebuild them from nothing.
	adoptedPeers bool
	// adoptedRemote is the part of a taken-over datapath's peer state that
	// involves other nodes, held until the control plane sends the remote
	// endpoints it is made from, or the owner drops it (keepAdoptedRemote,
	// DropAdoptedRemote). nil otherwise.
	adoptedRemote *adoptedRemote
	// adopted: what runs was taken over from pins (Adopted).
	adopted bool
	// endpointsKnown: SetEndpoints has run (EndpointsKnown).
	endpointsKnown bool

	// egressLog records whose the egress sessions were (session_log.go; nil: not
	// recorded).
	egressLog *egresslog.Log
	// unmarked is the table (tableID) that is without recordMark by this process.
	unmarked string
	// awaiting: markWhenSaved runs. closed: Close was called.
	awaiting, closed bool

	// afterScan, when not nil, runs in SweepSNAT after the scan of the sessions (tests).
	afterScan func()
}

// New returns a Datapath with no object loaded: it records state until
// LoadObject.
func New(logger *slog.Logger, opts ...Option) *Datapath {
	d := blank(logger)
	for _, o := range opts {
		o(d)
	}
	return d
}

func blank(logger *slog.Logger) *Datapath {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &Datapath{
		logger:     logger,
		flow:       defaultFlowCfg,
		lbSrcs:     map[[4]byte]bool{},
		in:         map[portKey]podDest{},
		out:        map[outKey]bool{},
		local:      map[outKey]bool{},
		localAddrs: map[[4]byte]bool{},
		podVeth:    map[[4]byte]uint32{},
		podIP6:     map[[4]byte][16]byte{},
		veths:      map[string]int{},
		vethPod:    map[uint32]vethPod{},
		egress:     map[egressAllowKey]uint8{},
		egress6:    map[egressAllow6Key]uint8{},
		maxAge:     map[[4]byte]uint64{},
		names:      map[egressNameKey]egressName{},
		dns:        map[egressDNSKey]bool{},
		dnsCfg:     defaultDNSCfg,
		peerIn:     map[portKey]podDest{},
		peerAllow:  map[peerAllowKey]bool{},
		xpeerIn:    map[portKey][4]byte{},
		xpeerPods:  map[[4]byte][4]byte{},
		peerIPOf:   map[string][4]byte{},
		egressErr:  map[string]error{},
		snat: snatCfg{
			PortLo: defaultSNATPortLo, PortHi: defaultSNATPortHi,
			TCPTransitoryNs: uint64(defaultTCPTransitory.Nanoseconds()),
			UDPUnrepliedNs:  uint64(defaultUDPUnreplied.Nanoseconds()),
		},
		vethLinks: map[string]link.Link{},
		vethIdx:   map[string]int{},
		gates:     map[string]*localGate{},
		gateUID:   agentUID(),
		pins:      map[string]pinner{},
	}
}

// Load is New + LoadObject.
func Load(objPath string, logger *slog.Logger) (*Datapath, error) {
	d := New(logger)
	if err := d.LoadObject(objPath); err != nil {
		return nil, err
	}
	return d, nil
}

// BoundInterface is the NIC the ingress program is attached to ("" if none yet).
func (d *Datapath) BoundInterface() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.nicLink == nil {
		return ""
	}
	return d.nic
}

// Loaded reports whether an object is loaded, and its path.
func (d *Datapath) Loaded() (bool, string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.coll != nil, d.object
}

// LoadedObject names the loaded object and gives its hex SHA-256 ("" for one taken over
// from pins). Both are empty when none is loaded.
func (d *Datapath) LoadedObject() (name, sum string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.coll == nil {
		return "", ""
	}
	return d.object, d.objectSum
}

// LoadObject loads the object at objPath and makes it the live datapath: its maps
// are filled from the current state, then its programs replace the running ones
// under the existing tcx links (or get attached, on the first load). On any
// failure the running datapath is left as it was.
//
// The flow table (netdp_flows) is not desired state: the ingress program fills
// it as clients arrive. The new object shares the running object's table when
// the two declare it alike, so replies of live flows keep flowing across the
// swap; otherwise it starts empty and each flow comes back with its client's
// next packet. The running object may be one a previous agent pinned
// (NewPinned); a pinned Datapath pins the new object in its place.
//
// An error that is an ebpfobj.Error is the object's own fault: it fails the same way
// again, and another object may load.
func (d *Datapath) LoadObject(objPath string) error {
	o, err := ebpfobj.Read(objPath)
	if err != nil {
		return fmt.Errorf("netdp: load: %w", err)
	}
	return d.load(o)
}

// LoadEmbedded is LoadObject with the object embedded in this binary, or
// ErrNoEmbeddedObject.
func (d *Datapath) LoadEmbedded() error {
	o, err := EmbeddedObject()
	if err != nil {
		return fmt.Errorf("netdp: load: %w", err)
	}
	return d.load(o)
}

func (d *Datapath) load(o ebpfobj.Object) error {
	spec, err := objectSpec(o)
	if err != nil {
		return fmt.Errorf("netdp: load: %w", err)
	}
	return d.loadSpec(spec, o.Name, o.Sum())
}

// loadSpec loads spec, which checkSpec passes. objPath and sum name the object.
func (d *Datapath) loadSpec(spec *ebpf.CollectionSpec, objPath, sum string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.checkWGLocked()
	coll, err := ebpf.NewCollectionWithOptions(spec, d.carryFlows(spec))
	if err != nil {
		return fmt.Errorf("netdp: create collection from %s: %w", objPath, ebpfobj.LoadError(err))
	}
	if err := d.fillMaps(coll); err != nil {
		coll.Close()
		return fmt.Errorf("netdp: fill maps of %s: %w", objPath, err)
	}
	egress6Err := d.fillEgress6Locked(coll)

	d.reserveSNATPortsLocked(coll)
	old, running := d.coll, d.runningLocked()
	if err := d.swapPrograms(coll.Programs["netdp_ingress"], coll.Programs["netdp_egress"], coll.Programs[wgProg]); err != nil {
		coll.Close()
		return err
	}
	d.coll, d.object, d.objectSum, d.mapsErr = coll, objPath, sum, nil // fillMaps wrote all that PodReady relies on
	d.adopted = false
	if egress6Err != nil {
		// Only now: had the swap failed, the object before would run on with its source,
		// and needs its networks. SetLocal6 tries again, and SetEndpoints for the allows.
		d.nets6, d.snat6 = nil, snat6Cfg{}
		d.logger.Warn("netdp: the pods reach nothing over IPv6 until the object takes what limits it", "object", objPath, "error", egress6Err)
	}
	d.recordReplacedLocked(running)
	d.warnNoVIP6Locked()
	if old != nil {
		old.Close()
	}
	if d.frozen != nil {
		d.frozen.Close()
		d.frozen = nil
	}
	if d.fence != nil {
		d.fence.Close()
		d.fence = nil
	}
	// The pinned objects first: should what follows fail, a restart still
	// takes over what runs now.
	if err := d.pinObjectLocked(); err != nil {
		d.logger.Warn("netdp: the datapath will not outlive this agent", "error", err)
	}
	// The setters leave the WireGuard device's peers alone while no object is
	// loaded. Before the NIC: should that fail, this is still done.
	wgErr := errors.Join(d.syncAcrossLocked(), d.attachWGLocked())
	// A link taken over from a previous agent on a NIC that is not the bound
	// one any more (or never bound in this run) moves to the bound NIC.
	if d.nicLink != nil && d.nicIdx != d.cfg.NICIfindex {
		d.closeNICLocked()
	}
	// First load with an interface already bound: attach now.
	if d.nicLink == nil && d.nic != "" {
		if err := d.attachNICLocked(); err != nil {
			return errors.Join(err, wgErr)
		}
	}
	if err := errors.Join(d.attachVethsLocked(), wgErr); err != nil {
		return err
	}
	d.logger.Info("netdp: object loaded", "object", objPath, "replaced", old != nil)
	return nil
}

// flowTables are the maps the programs fill as traffic arrives: the VIP flows
// (ingress), the egress SNAT sessions, the addresses learned from DNS answers
// (ingress), the peer connections (both), and how much of the session table each pod
// may still use (egress; snat_share.go).
// Carrying them keeps the pods' connections alive across a swap. mapDrops and
// mapDropsN are what was dropped lately (drops.go), carried so that it can still be seen.
var flowTables = []string{"netdp_flows", "netdp_flows_syn", "netdp_snat", "netdp_snat_rev", "netdp_peer_flows", "netdp_peer_flows_syn",
	"netdp_xpeer_flows", "netdp_xpeer_flows_syn", "netdp_flows6", "netdp_flows6_syn", mapLearned, mapLearnedN, mapLearned6, mapLearned6N,
	mapDrops, mapDropsN, mapSNATLimit, mapSNATOpened, mapSNATShared, mapRemote6, mapRemote6Addr}

// carryFlows returns the options that hand the running object's flow tables to
// a collection built from spec, each one that both declare with the same shape.
// Compatible compares type and sizes only: the C side renames a table whose
// layout changes. (An object that this process loaded has the layouts of the Go
// mirrors, checkSpec; what a pinned map holds cannot be asked without CAP_SYS_ADMIN.)
func (d *Datapath) carryFlows(spec *ebpf.CollectionSpec) ebpf.CollectionOptions {
	var opts ebpf.CollectionOptions
	running := d.runningLocked()
	if running == nil {
		return opts
	}
	for _, name := range flowTables {
		old, ms := running.Maps[name], spec.Maps[name]
		if old == nil || ms == nil {
			continue
		}
		if slices.Contains([]string{mapSNATLimit, mapSNATOpened, mapSNATShared, mapRemote6, mapRemote6Addr}, name) && opts.MapReplacements["netdp_snat"] == nil {
			continue // they are about the sessions of a table that stays behind
		}
		if err := ms.Compatible(old); err != nil {
			d.logger.Warn("netdp: flow table not carried over (new object declares it differently)", "map", name, "err", err)
			continue
		}
		if opts.MapReplacements == nil {
			opts.MapReplacements = map[string]*ebpf.Map{}
		}
		opts.MapReplacements[name] = old
	}
	return opts
}

// runningLocked is the object the links run: the loaded one, or a pinned one
// taken over without its state (frozen). nil when none runs.
func (d *Datapath) runningLocked() *ebpf.Collection {
	if d.coll != nil {
		return d.coll
	}
	return d.frozen
}

// prevProgsLocked are the programs the links run now (nil: none, or not
// known).
func (d *Datapath) prevProgsLocked() (ingress, egress *ebpf.Program) {
	if r := d.runningLocked(); r != nil {
		return r.Programs["netdp_ingress"], r.Programs["netdp_egress"]
	}
	return nil, d.fence
}

// swapPrograms points the NIC link at ingress, the WireGuard device's at wg and
// every veth link at egress. If one update fails, the links already moved go
// back to the programs they ran.
func (d *Datapath) swapPrograms(ingress, egress, wg *ebpf.Program) error {
	type moved struct {
		l    link.Link
		prev *ebpf.Program
	}
	var done []moved
	update := func(l link.Link, prev, next *ebpf.Program) error {
		if err := l.Update(next); err != nil {
			return err
		}
		done = append(done, moved{l, prev})
		return nil
	}
	fail := func(what string, err error) error {
		for _, m := range done {
			if m.prev != nil {
				_ = m.l.Update(m.prev)
			}
		}
		return fmt.Errorf("netdp: swap %s: %w", what, err)
	}
	prevIngress, prevEgress := d.prevProgsLocked()
	if d.nicLink != nil {
		if err := update(d.nicLink, prevIngress, ingress); err != nil {
			return fail("ingress on "+d.nic, err)
		}
	}
	if d.wgLink != nil {
		// Encryption is required then, so fillMaps made sure wg is there.
		var prev *ebpf.Program
		if r := d.runningLocked(); r != nil {
			prev = r.Programs[wgProg]
		}
		if err := update(d.wgLink, prev, wg); err != nil {
			return fail("ingress on "+wgDevice, err)
		}
	}
	for name, l := range d.vethLinks {
		if err := update(l, prevEgress, egress); err != nil {
			return fail("egress on "+name, err)
		}
	}
	return nil
}

// egressProgLocked is what runs on the pod veths: the object's egress program,
// the fence after Unload, or nil (nothing attached yet).
func (d *Datapath) egressProgLocked() *ebpf.Program {
	if d.coll != nil {
		return d.coll.Programs["netdp_egress"]
	}
	return d.fence
}

// Unload stops running the loaded object without opening the pods' egress: every
// pod veth switches to a built-in program that drops all but ARP (new pod veths
// get it too), and the NIC's ingress program is detached, so nothing is steered
// into the pods. The desired state is kept for the next LoadObject. If a veth
// cannot be switched, the object keeps running and the error is returned; once
// every veth runs the fence the unload has happened, and what fails after that
// (detaching the NIC, fencing a veth that appeared meanwhile — SetEndpoints
// retries it) is logged, not returned.
//
// Detaching instead would leave the pods' egress to the CNI plugin's pod guard
// alone (podnet.GuardPinDir), on the veths that have it, so the fence stays
// until an object is loaded again or the agent exits (the fence is not pinned;
// the pod guard fences the pods from then on). A pinned Datapath removes its
// pins once the fence is in place, so no later agent takes the object over.
func (d *Datapath) Unload() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.coll == nil && d.frozen == nil && d.fence != nil {
		return nil
	}
	fence, err := newFence()
	if err != nil {
		return err
	}
	// Veths first: if one cannot take the fence, the object stays as it was.
	_, prev := d.prevProgsLocked()
	var moved []link.Link
	for name, l := range d.vethLinks {
		if err := l.Update(fence); err != nil {
			for _, m := range moved {
				if prev != nil {
					_ = m.Update(prev)
				}
			}
			fence.Close()
			return fmt.Errorf("netdp: fence egress on %s: %w", name, err)
		}
		moved = append(moved, l)
	}
	// The pins go before the NIC's link is closed: closing a pinned link
	// would not detach it.
	d.unpinAllLocked()
	if d.nicLink != nil {
		if err := d.nicLink.Close(); err != nil {
			d.logger.Warn("netdp: unload: detach ingress", "interface", d.nic, "error", err)
		}
		d.nicLink = nil
	}
	d.closeWGLocked()
	d.recordAllLocked(d.runningLocked())
	if d.coll != nil {
		d.coll.Close()
	}
	if d.frozen != nil {
		d.frozen.Close()
	}
	d.coll, d.frozen, d.object, d.objectSum, d.fence = nil, nil, "", "", fence
	d.adopted = false
	if err := d.attachVethsLocked(); err != nil {
		d.logger.Warn("netdp: unload: fence new veths", "error", err)
	}
	d.logger.Warn("netdp: object unloaded; pod egress fenced (all but ARP dropped), nothing steered")
	return nil
}

// Fenced reports whether the fence (and no object) runs on the pod veths.
func (d *Datapath) Fenced() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.fence != nil
}

// newFence builds the egress program that runs while no object is loaded:
// podnet's fence program, the same one the CNI plugin pins at the tail of every
// pod veth as the pod guard (ARP passes, everything else is dropped).
func newFence() (*ebpf.Program, error) {
	prog, err := podnet.NewFenceProgram("netdp_fence")
	if err != nil {
		return nil, fmt.Errorf("netdp: build egress fence: %w", err)
	}
	return prog, nil
}

// fillMaps writes the desired state into a new object, but for the egress over IPv6
// (fillEgress6Locked).
func (d *Datapath) fillMaps(coll *ebpf.Collection) error {
	if err := d.withholdLimitedLocked(coll); err != nil {
		return err
	}
	return errors.Join(
		coll.Maps["netdp_config"].Put(uint32(0), d.cfg),
		syncSet(coll.Maps["netdp_lb_srcs"], d.lbSrcs, uint8(1)),
		syncSet(coll.Maps["netdp_ports_out"], d.out, uint8(1)),
		syncMap(coll.Maps["netdp_ports_in"], d.in),
		syncLocal(coll, d.local, d.localAddrs),
		syncPodVeth(coll, d.podVeth),
		writeVIP6(coll, d.vip6),
		syncPodIP6(coll, d.podIP6),
		writeFlowCfg(coll, d.flow),
		writeConfirmed(coll, d.confirmed),
		putMaxAge(coll, d.maxAge),   // before the allows it limits; coll has no others yet
		d.syncSNATPortsLocked(coll), // before the allows, too: a pod without its ports draws from all
		syncEgress(coll, d.egress),
		d.fillNames(coll),
		writeSNATCfg(coll, d.snat),
		syncPeers(coll, d.peerIn, d.peerAllow),
		syncXPeerCfg(coll, d.xcfg),
		syncXPeers(coll, d.xpeerIn, d.xpeerPods),
	)
}

// pruneAllows deletes from the loaded object the egress allows, peer ports,
// peer allows, peer ports across nodes and pods of other nodes that are not in
// the desired state, adding nothing.
func pruneAllows(coll *ebpf.Collection, egress map[egressAllowKey]uint8, in map[portKey]podDest, allow map[peerAllowKey]bool,
	xin map[portKey][4]byte, xpods map[[4]byte][4]byte) error {
	var errs []error
	if m := coll.Maps["netdp_egress_allow"]; m != nil {
		errs = append(errs, pruneMap(m, egress))
	}
	if m := coll.Maps["netdp_peer_allow"]; m != nil {
		errs = append(errs, pruneMap(m, allow))
	}
	if m := coll.Maps["netdp_peer_ports"]; m != nil {
		errs = append(errs, pruneMap(m, in))
	}
	if m := coll.Maps["netdp_xpeer_ports"]; m != nil {
		errs = append(errs, pruneMap(m, xin))
	}
	if m := coll.Maps["netdp_xpeer_pods"]; m != nil {
		errs = append(errs, pruneMap(m, xpods))
	}
	return errors.Join(errs...)
}

// syncPeers fills the peer ports and their allows when the object has them.
// An object built before peer ports lets no pod reach another. Every packet
// checks both maps, and an allow names the owner's IP, so it never passes to
// the next owner of a port; SetEndpoints prunes stale allows before a pod IP
// is bound to a new veth (pruneAllows), so a reused IP does not inherit them.
func syncPeers(coll *ebpf.Collection, in map[portKey]podDest, allow map[peerAllowKey]bool) error {
	p, a := coll.Maps["netdp_peer_ports"], coll.Maps["netdp_peer_allow"]
	if p == nil || a == nil {
		return nil
	}
	return errors.Join(syncMap(p, in), syncSet(a, allow, uint8(1)))
}

// syncXPeers fills the peer ports across nodes and the pods of other nodes
// when the object has them. An object built before them carries no pod's
// traffic to another node, and leaves IPIP to a pod of this node to the kernel.
func syncXPeers(coll *ebpf.Collection, xin map[portKey][4]byte, xpods map[[4]byte][4]byte) error {
	p, n := coll.Maps["netdp_xpeer_ports"], coll.Maps["netdp_xpeer_pods"]
	if p == nil || n == nil {
		return nil
	}
	return errors.Join(syncMap(n, xpods), syncMap(p, xin))
}

// syncEgress fills the egress allows and the built-in except ranges when the
// object has them. An object built before egress SNAT lets no pod out.
func syncEgress(coll *ebpf.Collection, egress map[egressAllowKey]uint8) error {
	a, e := coll.Maps["netdp_egress_allow"], coll.Maps["netdp_egress_except"]
	if a == nil || e == nil {
		return nil
	}
	// The except ranges first: an allow never runs without them.
	return errors.Join(syncMap(e, egressExceptMap()), syncMap(a, egress))
}

// writeSNATCfg sets the egress SNAT source and port range in an object that has
// netdp_snat_cfg.
func writeSNATCfg(coll *ebpf.Collection, sc snatCfg) error {
	m := coll.Maps["netdp_snat_cfg"]
	if m == nil {
		return nil
	}
	return m.Put(uint32(0), sc)
}

// followNICLocked takes over what depends on the bound NIC: its addresses (the
// egress SNAT sources) and its MTU (the WireGuard device's).
func (d *Datapath) followNICLocked() error {
	return errors.Join(d.refreshSNATLocked(), d.refreshSNAT6Locked(), d.refreshWGMTULocked())
}

// refreshSNATLocked points the egress SNAT at the bound NIC's primary IPv4
// address (the first non-secondary, global-scope one that is not the VIP), the
// address replies come back to. No NIC or no such address: no SNAT.
func (d *Datapath) refreshSNATLocked() error {
	var want [4]byte
	if d.nic != "" {
		l, err := netlink.LinkByName(d.nic)
		if err != nil {
			return fmt.Errorf("netdp: snat source: interface %q: %w", d.nic, err)
		}
		addrs, err := netlink.AddrList(l, netlink.FAMILY_V4)
		if err != nil {
			return fmt.Errorf("netdp: snat source: addresses of %q: %w", d.nic, err)
		}
		want = primaryIPv4(addrs, d.cfg.VIP)
	}
	if want == d.snat.SNATIP {
		return nil
	}
	d.snat.SNATIP = want
	d.logger.Info("netdp: egress snat source", "interface", d.nic, "address", net.IP(want[:]))
	if d.coll == nil {
		return nil
	}
	d.recordSNATIPLocked()
	return writeSNATCfg(d.coll, d.snat)
}

// primaryIPv4 picks the egress SNAT source among an interface's addresses.
func primaryIPv4(addrs []netlink.Addr, vip [4]byte) [4]byte {
	for _, a := range addrs {
		ip := a.IP.To4()
		if ip == nil || a.Flags&unix.IFA_F_SECONDARY != 0 || a.Scope != unix.RT_SCOPE_UNIVERSE {
			continue
		}
		if v := [4]byte(ip); v != vip {
			return v
		}
	}
	return [4]byte{}
}

// syncPodVeth fills netdp_pod_veth when the object has it. An object built
// before it does not check a pod's source against its veth.
func syncPodVeth(coll *ebpf.Collection, podVeth map[[4]byte]uint32) error {
	m := coll.Maps["netdp_pod_veth"]
	if m == nil {
		return nil
	}
	return syncMap(m, podVeth)
}

// writeVIP6 and syncPodIP6 fill the IPv6 VIP and the pods' IPv6 addresses when
// the object has them. An object built before them steers no IPv6: what comes
// for the IPv6 VIP is left to the kernel.
func writeVIP6(coll *ebpf.Collection, vip [16]byte) error {
	m := coll.Maps["netdp_vip6"]
	if m == nil {
		return nil
	}
	return m.Put(uint32(0), vip)
}

func syncPodIP6(coll *ebpf.Collection, podIP6 map[[4]byte][16]byte) error {
	m := coll.Maps["netdp_pod_ip6"]
	if m == nil {
		return nil
	}
	return syncMap(m, podIP6)
}

// writeFlowCfg sets the flow timeouts in an object that gates replies on flows
// (an older one has no netdp_flow_cfg and needs none).
func writeFlowCfg(coll *ebpf.Collection, fc flowCfg) error {
	m := coll.Maps["netdp_flow_cfg"]
	if m == nil {
		return nil
	}
	return m.Put(uint32(0), fc)
}

// setFlowTimeouts changes how long a flow stays valid after the client's last
// packet (tests use it to expire flows without waiting hours).
func (d *Datapath) setFlowTimeouts(tcp, udp time.Duration) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.flow = flowCfg{TCPTimeoutNs: uint64(tcp.Nanoseconds()), UDPTimeoutNs: uint64(udp.Nanoseconds())}
	if d.coll == nil {
		return nil
	}
	return writeFlowCfg(d.coll, d.flow)
}

// setSNATTimeouts changes the timeouts of egress sessions that are not
// established (tests use it to expire them without waiting minutes).
func (d *Datapath) setSNATTimeouts(tcpTransitory, udpUnreplied time.Duration) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.snat.TCPTransitoryNs = uint64(tcpTransitory.Nanoseconds())
	d.snat.UDPUnrepliedNs = uint64(udpUnreplied.Nanoseconds())
	if d.coll == nil {
		return nil
	}
	return writeSNATCfg(d.coll, d.snat)
}

// syncLocal fills netdp_local_out when the object has it. An object built
// before local_ports has no such map: VIP steering still works on it, and
// LocalReady reports every local_ports endpoint as not ready (fail closed).
func syncLocal(coll *ebpf.Collection, local map[outKey]bool, addrs map[[4]byte]bool) error {
	m, a := coll.Maps["netdp_local_out"], coll.Maps["netdp_local_addrs"]
	if m == nil || a == nil {
		return nil
	}
	return errors.Join(syncSet(m, local, uint8(1)), syncSet(a, addrs, uint8(1)))
}

// SetLocalAddrs replaces the node's own IPv4 addresses, which no egress reaches: the only
// destinations a local_ports reply may have. SetLocal6 is for the IPv6 ones.
func (d *Datapath) SetLocalAddrs(addrs []netip.Addr) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	want := map[[4]byte]bool{}
	for _, a := range addrs {
		if a.Is4() {
			want[a.As4()] = true
		}
	}
	d.localAddrs = want
	// The NIC's address may have changed too: follow it.
	nicErr := d.followNICLocked()
	if d.coll == nil {
		return nicErr
	}
	return errors.Join(nicErr, syncLocal(d.coll, d.local, d.localAddrs))
}

// LocalReady reports whether the pod of sandboxID is fenced: an object with
// netdp_local_out is loaded and its egress program is attached to the pod's host
// veth, and so is the gate if the pod's local_ports name their callers. Until then
// the node must not route to the pod or relay to it — the relay's host route would
// otherwise let the pod reach the node unfiltered.
func (d *Datapath) LocalReady(sandboxID string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.coll == nil {
		return errors.New("netdp: no datapath object loaded (dp_object slot netdp)")
	}
	if d.coll.Maps["netdp_local_out"] == nil || d.coll.Maps["netdp_local_addrs"] == nil {
		return fmt.Errorf("netdp: object %s has no netdp_local_out (built before local_ports)", d.object)
	}
	name, _, err := d.attachedLocked(sandboxID)
	if err != nil {
		return err
	}
	if err := d.gateErr[name]; err != nil {
		return fmt.Errorf("their callers cannot be restricted: %w", err)
	}
	return nil
}

// attachedLocked returns the host veth of sandboxID and its ifindex when the
// egress program is attached to it: to the veth that has that name now, not
// to one an earlier CNI ADD made under the same name.
func (d *Datapath) attachedLocked(sandboxID string) (string, int, error) {
	name, err := podnet.HostVethName(sandboxID)
	if err != nil {
		return "", 0, err
	}
	idx, known := d.veths[name]
	if _, ok := d.vethLinks[name]; !ok || !known || d.vethIdx[name] != idx {
		return "", 0, fmt.Errorf("netdp: egress not attached on %s yet", name)
	}
	return name, idx, nil
}

// PodReady reports whether the pod of sandboxID, at podIP, has its datapath:
// an object is loaded, its egress program is attached to the pod's host veth,
// the last SetEndpoints bound podIP to that veth and wrote it into the
// object's maps (netdp_pod_veth, read back from the kernel when the object has
// it) together with the pod's egress allows. A VIP or peer port the pod lost
// to another claim does not hold it (SetEndpoints reports those). The
// workload engine starts a pod-network container only then: before it, the pod
// has only the CNI plugin's guard, so its first connections (DNS included)
// would be dropped and the VIP would not reach it.
func (d *Datapath) PodReady(sandboxID string, podIP netip.Addr) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.coll == nil {
		return errors.New("netdp: no datapath object loaded (dp_object slot netdp)")
	}
	name, idx, err := d.attachedLocked(sandboxID)
	if err != nil {
		return err
	}
	if !podIP.Is4() {
		return fmt.Errorf("netdp: pod IP %v: only IPv4 is steered", podIP)
	}
	ip := podIP.As4()
	if got, ok := d.podVeth[ip]; !ok || got != uint32(idx) {
		return fmt.Errorf("netdp: pod IP %v not bound to %s yet (not synced, or another pod claims it)", podIP, name)
	}
	if err := d.egressErr[name]; err != nil {
		return fmt.Errorf("netdp: egress allows not installed: %w", err)
	}
	if _, limited := d.maxAge[ip]; limited && !hasMaxAge(d.coll) {
		return fmt.Errorf("netdp: %w", errNoMaxAge)
	}
	if d.mapsErr != nil {
		return fmt.Errorf("netdp: last datapath sync failed: %w", d.mapsErr)
	}
	if m := d.coll.Maps["netdp_pod_veth"]; m != nil {
		var got uint32
		if err := m.Lookup(ip, &got); err != nil {
			return fmt.Errorf("netdp: netdp_pod_veth[%v]: %w", podIP, err)
		}
		if got != uint32(idx) {
			return fmt.Errorf("netdp: netdp_pod_veth[%v] = ifindex %d, want %d (%s)", podIP, got, idx, name)
		}
	}
	return nil
}

// Close releases what this process holds. Pinned links, programs and maps stay
// (NewPinned): the datapath runs on, for the next agent to take over.
func (d *Datapath) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.closeLocked()
}

func (d *Datapath) closeLocked() error {
	var errs []error
	if d.nicLink != nil {
		errs = append(errs, d.nicLink.Close())
	}
	if d.pinDir == "" {
		d.closeWGLocked()
	} else if d.wgLink != nil {
		errs = append(errs, d.wgLink.Close())
	}
	for _, l := range d.vethLinks {
		errs = append(errs, l.Close())
	}
	for _, g := range d.gates { // after the egress, which lets the pods answer
		errs = append(errs, g.link.Close())
	}
	if d.pinDir == "" {
		d.recordAllLocked(d.coll) // the sessions go with the maps
	}
	d.closeLogLocked()
	if d.coll != nil {
		d.coll.Close()
	}
	if d.fence != nil {
		d.fence.Close()
	}
	if d.frozen != nil {
		d.frozen.Close()
	}
	return errors.Join(errs...)
}

func (d *Datapath) writeConfig() error {
	if d.coll == nil {
		return nil
	}
	return d.coll.Maps["netdp_config"].Put(uint32(0), d.cfg)
}

// BindInterface sets the NIC l4lb's IPIP arrives on (and replies leave by) and,
// once an object is loaded, attaches the ingress program there. Rebinding to
// another NIC moves it.
func (d *Datapath) BindInterface(name string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if name == d.nic && (d.nicLink != nil || d.coll == nil) {
		return nil
	}
	l, err := netlink.LinkByName(name)
	if err != nil {
		return fmt.Errorf("netdp: interface %q: %w", name, err)
	}
	d.nic = name
	d.cfg.NICIfindex = uint32(l.Attrs().Index)
	nicErr := d.followNICLocked()
	if d.coll == nil {
		return nicErr
	}
	if d.nicLink != nil && d.nicIdx == d.cfg.NICIfindex {
		// Attached there already: a link taken over from a previous agent.
		return errors.Join(nicErr, d.writeConfig())
	}
	if d.nicLink != nil {
		d.closeNICLocked()
	}
	if err := d.attachNICLocked(); err != nil {
		return err
	}
	return errors.Join(nicErr, d.writeConfig())
}

// closeNICLocked detaches the NIC's link (its pin first).
func (d *Datapath) closeNICLocked() {
	d.unpinNICLocked()
	_ = d.nicLink.Close()
	d.nicLink, d.nicIdx = nil, 0
}

func (d *Datapath) attachNICLocked() error {
	tl, err := link.AttachTCX(link.TCXOptions{
		Interface: int(d.cfg.NICIfindex),
		Program:   d.coll.Programs["netdp_ingress"],
		Attach:    ebpf.AttachTCXIngress,
	})
	if err != nil {
		return fmt.Errorf("netdp: attach ingress on %s: %w", d.nic, err)
	}
	d.nicLink, d.nicIdx = tl, d.cfg.NICIfindex
	d.logger.Info("netdp: ingress attached", "interface", d.nic, "ifindex", d.cfg.NICIfindex)
	if err := d.pinNICLocked(); err != nil {
		d.logger.Warn("netdp: ingress link not pinned: it will not outlive this agent", "error", err)
	}
	return nil
}

// Undriven reports whether what runs is a pinned datapath that this agent took over but
// could not read back (NewPinned): it carries the pods' traffic, but no change reaches it,
// and no new pod gets its network, until an object loads.
func (d *Datapath) Undriven() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.frozen != nil
}

// UnknownMaps are the maps of an Undriven datapath that this package does not know: those
// of a newer agent's object. What they limit ends when an object of this agent's age
// replaces it.
func (d *Datapath) UnknownMaps() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.frozen == nil {
		return nil
	}
	var out []string
	for name := range d.frozen.Maps {
		if !knownMap(name) {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// EndpointsKnown reports whether this process was told the node's pods (SetEndpoints). An
// object that replaces an Undriven datapath before that cuts every pod off.
func (d *Datapath) EndpointsKnown() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.endpointsKnown
}

// SetVIP sets the address of the VIP's family that the datapath steers (and
// SNATs replies to); the other family's stays. The IPv6 VIP reaches the pods
// that have an IPv6 address (workload.Endpoint.PodIP6), once an object that
// knows it is loaded.
func (d *Datapath) SetVIP(vip netip.Addr) error {
	vip = vip.Unmap()
	if !vip.IsValid() {
		return errors.New("netdp: no VIP")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if vip.Is6() {
		d.vip6 = vip.As16()
		if d.coll == nil {
			return nil
		}
		d.warnNoVIP6Locked()
		return writeVIP6(d.coll, d.vip6)
	}
	d.cfg.VIP = vip.As4()
	return d.writeConfig()
}

// RemoveVIP stops steering vip to the pods, and their replies from it. Another VIP that
// has taken its place stays.
func (d *Datapath) RemoveVIP(vip netip.Addr) error {
	vip = vip.Unmap()
	d.mu.Lock()
	defer d.mu.Unlock()
	// Compared with what was set last and written either way: the write may have failed.
	if vip.Is6() {
		if d.vip6 == vip.As16() {
			d.vip6 = [16]byte{}
		}
		if d.coll == nil {
			return nil
		}
		return writeVIP6(d.coll, d.vip6)
	}
	if vip.Is4() && d.cfg.VIP == vip.As4() {
		d.cfg.VIP = [4]byte{}
	}
	return d.writeConfig()
}

// warnNoVIP6Locked says that the loaded object cannot steer the IPv6 VIP.
func (d *Datapath) warnNoVIP6Locked() {
	if d.vip6 != [16]byte{} && d.coll.Maps["netdp_vip6"] == nil {
		d.logger.Warn("netdp: the loaded object was built before IPv6 VIPs: this one reaches no pod until a newer object is loaded",
			"vip", netip.AddrFrom16(d.vip6), "object", d.object)
	}
}

// SetLBSources replaces the set of l4lb fronts whose IPIP the ingress program
// will decap. IPIP from any other source is left to the kernel.
func (d *Datapath) SetLBSources(srcs []netip.Addr) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	want := map[[4]byte]bool{}
	for _, a := range srcs {
		if a.Is4() {
			want[a.As4()] = true
		}
	}
	d.lbSrcs = want
	if d.coll == nil {
		return nil
	}
	return syncSet(d.coll.Maps["netdp_lb_srcs"], d.lbSrcs, uint8(1))
}

// linkByName and linkList are how SetEndpoints finds the pods' host veths (a
// test stands in for the kernel).
var (
	linkByName = netlink.LinkByName
	linkList   = netlink.LinkList
)

// ErrNotWithdrawn is in the error of a SetEndpoints after which the maps of the datapath
// may still hold something of an earlier SetEndpoints that these endpoints do not
// declare. An error without it is about what did not go in: a pod whose veth is not there
// yet, a port another pod has, a declaration that the object was built before, a program
// that could not be attached to a veth (the CNI plugin's guard is left there).
var ErrNotWithdrawn = errors.New("what is no longer declared may still be allowed")

// notWithdrawn puts ErrNotWithdrawn into err, unless err is nil.
func notWithdrawn(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%w: %w", ErrNotWithdrawn, err)
}

// SetEndpoints makes the port maps, the pod IP -> veth binding and the egress
// attachments match eps. A port or a pod IP claimed by two endpoints goes to the
// first by name (eps is sorted by name) and the other claim is reported in the
// returned error (an endpoint that loses its IP gets no ports either); an
// endpoint whose host veth is not there yet is skipped and reported (the next
// sync retries). The error has ErrNotWithdrawn if something undeclared may be left.
func (d *Datapath) SetEndpoints(eps []workload.Endpoint) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.endpointsKnown = true
	var errs []error
	in := map[portKey]podDest{}
	out := map[outKey]bool{}
	local := map[outKey]bool{}
	gated, gateErr := map[string]bool{}, map[string]error{} // by host veth name
	podVeth := map[[4]byte]uint32{}
	podIP6 := map[[4]byte][16]byte{}
	ipOwner := map[[4]byte]string{}
	veths := map[string]int{}
	owner := map[portKey]string{}
	egress, egress6 := map[egressAllowKey]uint8{}, map[egressAllow6Key]uint8{}
	maxAge := map[[4]byte]uint64{}
	names, dns := map[egressNameKey]egressName{}, map[egressDNSKey]bool{}
	var peers []peerClaim
	var owners []egresslog.Owner
	egressErr := map[string]error{}
	ipOf := map[string][4]byte{} // endpoint name -> its pod IP, for the peer allows
	for _, ep := range eps {
		name, err := podnet.HostVethName(ep.SandboxID)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", ep.Name, err))
			continue
		}
		l, err := linkByName(name)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: host veth %s: %w", ep.Name, name, err))
			continue
		}
		podMAC, _ := podnet.PodMAC(ep.SandboxID)
		dest := podDest{Ifindex: uint32(l.Attrs().Index), PodIP: ep.PodIP.As4()}
		copy(dest.PodMAC[:], podMAC)
		copy(dest.HostMAC[:], l.Attrs().HardwareAddr)
		veths[name] = l.Attrs().Index
		d.nameVethLocked(dest.Ifindex, ep.Name)
		if err := claimPodIP(podVeth, ipOwner, ep.Name, dest); err != nil {
			// Two endpoints report one IP: only the first may send from it.
			// The second gets no ports: its replies would be dropped, so
			// steering clients to it would only black-hole them.
			errs = append(errs, err)
			continue
		}
		ipOf[ep.Name] = dest.PodIP
		owners = append(owners, egresslog.Owner{Container: ep.Name, Sandbox: ep.SandboxID, PodIP: ep.PodIP, Ifindex: dest.Ifindex, Boot: bootID()})
		if ep.PodIP6.IsValid() {
			// The datapath finds the pod from the last 4 bytes.
			if ep.PodIP6 == podnet.PodIPv6(ep.PodIP) {
				podIP6[dest.PodIP] = ep.PodIP6.As16()
			} else {
				errs = append(errs, fmt.Errorf("%s: pod IPv6 %v is not the one of pod IP %v: it has no IPv6 VIP and no IPv6 egress", ep.Name, ep.PodIP6, ep.PodIP))
			}
		}
		if len(ep.PeerPorts) > 0 {
			peers = append(peers, peerClaim{name: ep.Name, dest: dest, ports: ep.PeerPorts})
		}
		errs = append(errs, claimPorts(in, out, owner, ep.Name, dest, ep.Ports)...)
		answers := ep.LocalPorts
		if namesCallers(answers) {
			// Before the maps let the pod answer the node (localgate.go).
			gated[name] = true
			if err := d.gateLocked(name, l.Attrs().Index); err != nil {
				gateErr[name] = err
				errs = append(errs, fmt.Errorf("%s: local_ports not let through: %w", ep.Name, err))
				answers = nil
			}
		}
		for _, lp := range answers {
			local[outKey{PodIP: dest.PodIP, Proto: ipprotoTCP, Port: be16(lp.ContainerPort)}] = true
		}
		err = nil
		if ep.EgressMaxAge > 0 {
			maxAge[dest.PodIP] = uint64(ep.EgressMaxAge.Nanoseconds())
			if d.coll != nil && !hasMaxAge(d.coll) {
				err = fmt.Errorf("%s: %w", ep.Name, errNoMaxAge)
			}
		}
		if err == nil {
			err = claimEgress(egress, ep.Name, dest.PodIP, ep.Egress)
		}
		if err == nil {
			err = claimEgress6(egress, egress6, ep.Name, dest.PodIP, ep.Egress)
		}
		if err == nil {
			err = claimNames(names, dns, ep.Name, dest.PodIP, ep.Egress)
		}
		if err != nil {
			egressErr[name] = err
			errs = append(errs, err)
		}
	}
	// Fence every pod veth on the node, not only the endpoints the engine
	// reported this time: a pod whose status read failed (or that the engine
	// does not know yet, after a restart) keeps its egress program. Under the
	// default-deny egress the fence is a security property, so it follows the
	// existence of the veth.
	if links, err := linkList(); err == nil {
		veths = fencedVeths(veths, links)
	} else {
		errs = append(errs, fmt.Errorf("list links: %w", err))
	}
	d.peerClaims, d.peerIPOf, d.adoptedPeers = peers, ipOf, false
	// A node without a key is not reported here: SetRemoteEndpoints does, and it
	// says nothing about these declarations, which are in place without it.
	remote, _ := d.remotesLocked()
	ps, peerErrs := claimAllPeers(peers, ipOf, remote)
	errs = append(errs, peerErrs...)
	if d.adoptedRemote != nil {
		keepAdoptedRemote(&ps, d.adoptedRemote, peers, ipOf, podVeth)
	}
	if err := d.recordOwnersLocked(owners); err != nil {
		errs = append(errs, err)
	}
	d.in, d.out, d.local, d.podVeth, d.veths, d.egress = in, out, local, podVeth, veths, egress
	d.egress6, d.names, d.dns, d.podIP6, d.maxAge, d.gateErr = egress6, names, dns, podIP6, maxAge, gateErr
	d.dnsCfg.Marked = 1 // claimEgress marked the servers
	d.peerIn, d.peerAllow, d.xpeerIn, d.xpeerPods, d.egressErr = ps.in, ps.allow, ps.xin, ps.xpods, egressErr
	if d.coll == nil {
		if d.fence != nil { // unloaded: new pod veths get the fence
			errs = append(errs, d.attachVethsLocked())
		}
		if d.frozen == nil {
			errs = append(errs, d.ungateLocked(gated))
		} else { // it has entries that this agent cannot remove
			errs = append(errs, notWithdrawn(errors.New("netdp: the pinned datapath runs on as it was until an object loads")))
		}
		return errors.Join(errs...)
	}

	// Egress attachments first, so a pod never receives traffic it can't answer.
	if err := d.attachVethsLocked(); err != nil {
		errs = append(errs, err)
	}
	// Then the allows that are going away, before netdp_pod_veth binds a pod
	// IP to its next owner: a reused IP must not pass its old owner's allows,
	// not even between two of these writes. The new allows come last.
	// mapErrs are the writes PodReady relies on (see mapsErr).
	var mapErrs []error
	if err := pruneAllows(d.coll, d.egress, d.peerIn, d.peerAllow, d.xpeerIn, d.xpeerPods); err != nil {
		mapErrs = append(mapErrs, err)
	}
	if err := pruneEgress6(d.coll, d.egress6); err != nil {
		mapErrs = append(mapErrs, err)
	}
	if err := d.pruneNamesLocked(d.coll); err != nil {
		mapErrs = append(mapErrs, err)
	}
	// The limits before the allows that they limit: no allow is added without its
	// limit, so if one is not written, the egress stays as it is until the next sync.
	// A limit goes only after the allows it was for. Neither holds back the allows of a
	// node on which no pod has a limit.
	pruned := len(mapErrs) == 0
	limitsIn := true
	if err := putMaxAge(d.coll, d.maxAge); err != nil {
		mapErrs = append(mapErrs, err)
		limitsIn = false
	} else if pruned {
		if err := pruneMaxAge(d.coll, d.maxAge); err != nil {
			mapErrs = append(mapErrs, err)
		}
	}
	if err := syncSet(d.coll.Maps["netdp_ports_out"], d.out, uint8(1)); err != nil {
		errs = append(errs, err)
	}
	if err := syncMap(d.coll.Maps["netdp_ports_in"], d.in); err != nil {
		errs = append(errs, err)
	}
	if err := syncLocal(d.coll, d.local, d.localAddrs); err != nil {
		errs = append(errs, err)
	} else if err := d.ungateLocked(gated); err != nil {
		errs = append(errs, err)
	}
	if err := syncPodVeth(d.coll, d.podVeth); err != nil {
		mapErrs = append(mapErrs, err)
	}
	if err := syncPodIP6(d.coll, d.podIP6); err != nil {
		errs = append(errs, err)
	}
	// Before the allows: a pod without its ports draws from those of all.
	if err := d.syncSNATPortsLocked(d.coll); err != nil {
		errs = append(errs, err)
	}
	if limitsIn {
		// Not a reason to hold every pod: if it fails, no pod sends over IPv6.
		if err := d.writeLimits6Locked(); err != nil {
			errs = append(errs, err)
		}
		// Nor is this: what had to go was pruned above.
		if err := syncAllow6(d.coll, d.egress6); err != nil {
			errs = append(errs, err)
		}
		if err := syncEgress(d.coll, d.egress); err != nil {
			mapErrs = append(mapErrs, err)
		}
		// Not a reason to hold every pod (mapErrs): only the names are missing.
		if err := syncNames(d.coll, d.names, d.dns, d.dnsCfg); err != nil {
			errs = append(errs, err)
		}
	}
	if err := d.egress6MissingLocked(); err != nil {
		errs = append(errs, err)
	}
	if err := syncPeers(d.coll, d.peerIn, d.peerAllow); err != nil {
		errs = append(errs, err)
	}
	if err := d.syncAcrossLocked(); err != nil {
		errs = append(errs, err)
	}
	d.mapsErr = errors.Join(mapErrs...)
	return errors.Join(append(errs, mapErrs...)...)
}

// SetRemoteEndpoints replaces the pod-network containers of other nodes that
// peer ports across nodes involve (see workload.RemoteEndpoint): a pod here
// then reaches such a container's peer port at the gateway when its
// declaration names the pod, in IPIP to its node, and such a container reaches
// a peer port here when the declaration here names it. A remote endpoint that
// cannot be told apart (its name or pod IP also a pod here, or reported twice)
// is left out and reported, as is everything claimAllPeers reports. When
// encryption is required (RequireEncryption), so is one whose node has no usable
// key.
func (d *Datapath) SetRemoteEndpoints(rs []workload.RemoteEndpoint) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.remote = append([]workload.RemoteEndpoint(nil), rs...)
	d.adoptedRemote = nil // the control plane's set stands from here on
	return d.applyRemoteLocked()
}

// applyRemoteLocked makes the peer maps, and the WireGuard device's peers, from
// the last declarations and remote endpoints.
func (d *Datapath) applyRemoteLocked() error {
	if d.adoptedPeers {
		// Read back from a pinned datapath: they stand until SetEndpoints
		// brings the declarations they are made from.
		return nil
	}
	remote, errs := d.remotesLocked()
	ps, peerErrs := claimAllPeers(d.peerClaims, d.peerIPOf, remote)
	errs = append(errs, peerErrs...)
	if d.adoptedRemote != nil {
		keepAdoptedRemote(&ps, d.adoptedRemote, d.peerClaims, d.peerIPOf, d.podVeth)
	}
	d.peerIn, d.peerAllow, d.xpeerIn, d.xpeerPods = ps.in, ps.allow, ps.xin, ps.xpods
	if d.coll == nil {
		return errors.Join(errs...)
	}
	// What goes away first, as in SetEndpoints: an allow or a placement never
	// outlives the declaration it was made for, not even between two writes.
	// A failed prune holds PodReady (mapsErr) until a SetEndpoints prunes
	// cleanly.
	if err := pruneAllows(d.coll, d.egress, d.peerIn, d.peerAllow, d.xpeerIn, d.xpeerPods); err != nil {
		d.mapsErr = errors.Join(d.mapsErr, err)
		errs = append(errs, err)
	}
	errs = append(errs,
		syncPeers(d.coll, d.peerIn, d.peerAllow),
		d.syncAcrossLocked())
	return errors.Join(errs...)
}

// holdAdoptedRemoteLocked starts the hold of what the taken-over datapath
// holds between nodes (keepAdoptedRemote), from the state just read back.
func (d *Datapath) holdAdoptedRemoteLocked() {
	d.adoptedRemote = &adoptedRemote{allow: d.peerAllow, xin: d.xpeerIn, xpods: d.xpeerPods, podVeth: d.podVeth}
}

// DropAdoptedRemote ends the hold of a taken-over datapath's entries between
// nodes: the next SetEndpoints builds them from the declarations and the
// remote endpoints alone, so without remote endpoints none is left. The owner
// calls it before it syncs a set of declarations other than the one the
// taken-over datapath was last synced with: the hold cannot tell which of the
// old entries such a set has withdrawn.
func (d *Datapath) DropAdoptedRemote() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.adoptedRemote = nil
}

// adoptedRemote is what a taken-over datapath held when it was read back
// (pin.go): the peer allows, the peer ports owned on other nodes, the pods of
// other nodes, and which veth each pod IP of this node was bound to.
type adoptedRemote struct {
	allow   map[peerAllowKey]bool
	xin     map[portKey][4]byte
	xpods   map[[4]byte][4]byte
	podVeth map[[4]byte]uint32
}

// keepAdoptedRemote puts back into ps the taken-over entries that involve
// another node. An agent that restarted knows its own pods again before the
// control plane has sent the remote endpoints (the pods come from the restored
// container set, the remote endpoints only from the control plane), and
// claimAllPeers without them builds a set with no other node in it: syncing
// that would cut the connections between nodes that the taken-over datapath
// still carries. So until SetRemoteEndpoints, these stay as they were:
//
//   - the pods of other nodes, unless the address is now a pod's here;
//   - an allow from such a pod to a peer port here, while the owner is the
//     pod it was (same address on the same veth), still owns the port, and
//     still names a container that is not on this node;
//   - a peer port owned on another node that no pod here declares, and the
//     allows to it from the pods that are what they were.
//
// A pod created since (another veth) gets none of them, so an address that
// was reused does not inherit an allow.
//
// The maps hold addresses, not names, so this cannot tell that a declaration
// here now names another container than the one an allow was made for. The
// owner therefore keeps the hold only while it syncs the very declarations
// the taken-over datapath was last synced with, and drops it otherwise
// (DropAdoptedRemote). What the declarations of the other nodes say now is
// not known either way; these entries are as old as the agent's restart, and
// the control plane's set replaces them.
func keepAdoptedRemote(ps *peerSet, a *adoptedRemote, claims []peerClaim, ipOf map[string][4]byte, podVeth map[[4]byte]uint32) {
	same := func(ip [4]byte) bool { // the pod at ip is the one the entries were made for
		idx, ok := podVeth[ip]
		was, had := a.podVeth[ip]
		return ok && had && idx == was
	}
	for ip, node := range a.xpods {
		if _, here := podVeth[ip]; !here {
			if _, known := ps.xpods[ip]; !known {
				ps.xpods[ip] = node
			}
		}
	}
	remote := func(ip [4]byte) bool {
		_, was := a.xpods[ip]
		_, is := ps.xpods[ip]
		return was && is
	}
	// names[owner address, port]: the owner's declaration names a container
	// that is not on this node.
	type ownedPort struct {
		ip [4]byte
		k  portKey
	}
	names := map[ownedPort]bool{}
	for _, c := range claims {
		for _, p := range c.ports {
			if _, here := ipOf[p.From]; here || p.From == "" { // "": a group's port, no caller
				continue
			}
			if proto, err := protoNumber(p.Proto); err == nil {
				names[ownedPort{c.dest.PodIP, portKey{Proto: proto, Port: be16(p.Port)}}] = true
			}
		}
	}
	// A port a pod here declares is not another node's, also when two pods
	// here contest it and neither owns it.
	declared := map[portKey]bool{}
	for _, c := range claims {
		for _, p := range c.ports {
			if proto, err := protoNumber(p.Proto); err == nil {
				declared[portKey{Proto: proto, Port: be16(p.Port)}] = true
			}
		}
	}
	for k, owner := range a.xin {
		if declared[k] || !remote(owner) {
			continue
		}
		if _, known := ps.xin[k]; !known && len(ps.xin) < xpeerPortsMax {
			ps.xin[k] = owner
		}
	}
	for k := range a.allow {
		pk := portKey{Proto: k.Proto, Port: k.Port}
		var keep bool
		switch {
		case remote(k.SrcIP): // another node's pod to a peer port here
			owner, ok := ps.in[pk]
			keep = ok && owner.PodIP == k.DstIP && same(k.DstIP) && names[ownedPort{k.DstIP, pk}]
		case remote(k.DstIP): // a pod here to a peer port on another node
			keep = ps.xin[pk] == k.DstIP && same(k.SrcIP)
		}
		if keep && len(ps.allow) < peerAllowMax {
			ps.allow[k] = true
		}
	}
}

// peerClaim is one endpoint's peer_ports declaration, as SetEndpoints collects
// them before every endpoint's pod IP is known.
type peerClaim struct {
	name  string
	dest  podDest
	ports []workload.PeerPort
}

// peerSet is what the peer_ports declarations put in the maps.
type peerSet struct {
	in    map[portKey]podDest   // netdp_peer_ports: owners on this node
	allow map[peerAllowKey]bool // netdp_peer_allow: who may reach them, here or on another node
	xin   map[portKey][4]byte   // netdp_xpeer_ports: owners on another node, by pod IP
	xpods map[[4]byte][4]byte   // netdp_xpeer_pods: pod IP of another node -> its node
}

// claimPeers is claimAllPeers for the pods of this node alone.
func claimPeers(claims []peerClaim, ipOf map[string][4]byte) (map[portKey]podDest, map[peerAllowKey]bool, []error) {
	s, errs := claimAllPeers(claims, ipOf, nil)
	return s.in, s.allow, errs
}

// claimAllPeers turns the declarations into the peer port owners and the
// allows. claims and ipOf are the pods of this node, remote the containers of
// other nodes (workload.RemoteEndpoint). The gateway ports this node's pods
// can dial are those of every owner here and those of every owner elsewhere
// whose declaration names a pod here: one owner per (proto, port), wherever it
// runs. A (proto, port) declared by two of them gets no owner at all, and the
// conflict is reported: giving it to one of them (by name, or to whichever was
// ready first) would let a later declaration take the port over, with its
// callers' connections. A named container that is neither a pod endpoint of
// this node nor a remote endpoint (not there yet, host network) gets no
// allow, silently: it may appear later. An owner whose allows would overflow
// netdp_peer_allow gets none of them (reported).
//
// Remote endpoints are checked first (checkRemote): the datapath tells pods
// apart by IP alone, so one that cannot be told apart is left out.
func claimAllPeers(claims []peerClaim, ipOf map[string][4]byte, remote []workload.RemoteEndpoint) (peerSet, []error) {
	s := peerSet{in: map[portKey]podDest{}, allow: map[peerAllowKey]bool{}, xin: map[portKey][4]byte{}, xpods: map[[4]byte][4]byte{}}
	rs, errs := checkRemote(ipOf, remote)
	remoteIP := map[string][4]byte{}
	for _, r := range rs {
		remoteIP[r.Name] = r.PodIP.As4()
		s.xpods[r.PodIP.As4()] = r.Node.As4()
	}
	declared := map[portKey][]string{} // who declares each (proto, port)
	note := func(name string, mine map[portKey]bool, p workload.PeerPort) {
		if proto, err := protoNumber(p.Proto); err == nil {
			k := portKey{Proto: proto, Port: be16(p.Port)}
			if !mine[k] {
				mine[k] = true
				declared[k] = append(declared[k], name)
			}
		}
	}
	for _, c := range claims {
		mine := map[portKey]bool{}
		for _, p := range c.ports {
			note(c.name, mine, p)
		}
	}
	for _, r := range rs {
		mine := map[portKey]bool{}
		for _, p := range r.PeerPorts {
			if _, here := ipOf[p.From]; here {
				note(r.Name, mine, p)
			}
		}
	}
	contested := map[portKey]bool{}
	for k, names := range declared {
		if len(names) > 1 {
			contested[k] = true
			proto := "tcp"
			if k.Proto == ipprotoUDP {
				proto = "udp"
			}
			errs = append(errs, fmt.Errorf("peer port %s:%d declared by %s: no one gets it", proto, uint16(k.Port[0])<<8|uint16(k.Port[1]), strings.Join(names, ", ")))
		}
	}
	addAllows := func(owner string, add map[peerAllowKey]bool) {
		if len(s.allow)+len(add) > peerAllowMax {
			errs = append(errs, fmt.Errorf("%s: %d peer allows do not fit (netdp_peer_allow holds %d, %d in use)", owner, len(add), peerAllowMax, len(s.allow)))
			return
		}
		for k := range add {
			s.allow[k] = true
		}
	}
	for _, c := range claims {
		mine := map[portKey]bool{}
		add := map[peerAllowKey]bool{}
		for _, p := range c.ports {
			proto, err := protoNumber(p.Proto)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: peer port %v: %w", c.name, p, err))
				continue
			}
			k := portKey{Proto: proto, Port: be16(p.Port)}
			if contested[k] {
				continue
			}
			if !mine[k] && len(s.in) >= peerPortsMax {
				errs = append(errs, fmt.Errorf("%s: peer port %s:%d does not fit (netdp_peer_ports holds %d)", c.name, p.Proto, p.Port, peerPortsMax))
				continue
			}
			mine[k] = true
			s.in[k] = c.dest
			src, ok := ipOf[p.From]
			if !ok {
				src, ok = remoteIP[p.From]
			}
			if !ok || src == c.dest.PodIP {
				continue
			}
			add[peerAllowKey{SrcIP: src, DstIP: c.dest.PodIP, Proto: proto, Port: k.Port}] = true
		}
		addAllows(c.name, add)
	}
	for _, r := range rs {
		mine := map[portKey]bool{}
		add := map[peerAllowKey]bool{}
		owner := r.PodIP.As4()
		for _, p := range r.PeerPorts {
			src, here := ipOf[p.From]
			if !here {
				continue // between two other nodes: nothing for this node
			}
			proto, err := protoNumber(p.Proto)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s (another node): peer port %v: %w", r.Name, p, err))
				continue
			}
			k := portKey{Proto: proto, Port: be16(p.Port)}
			if contested[k] {
				continue
			}
			if !mine[k] && len(s.xin) >= xpeerPortsMax {
				errs = append(errs, fmt.Errorf("%s (another node): peer port %s:%d does not fit (netdp_xpeer_ports holds %d)", r.Name, p.Proto, p.Port, xpeerPortsMax))
				continue
			}
			mine[k] = true
			s.xin[k] = owner
			add[peerAllowKey{SrcIP: src, DstIP: owner, Proto: proto, Port: k.Port}] = true
		}
		addAllows(r.Name, add)
	}
	return s, errs
}

// checkRemote returns the remote endpoints the datapath can use, sorted by
// name, and why the others are left out: a name or pod IP that is also a pod's
// here, or that another remote endpoint reports too (all of those are left
// out), an address that is not IPv4, or more than netdp_xpeer_pods holds.
// This covers a pod subnet that moved while its old leases live on: the
// control plane may then report one address for two pods, and the datapath
// never lets one address stand for both.
func checkRemote(ipOf map[string][4]byte, remote []workload.RemoteEndpoint) ([]workload.RemoteEndpoint, []error) {
	var errs []error
	localIP := map[[4]byte]string{}
	for name, ip := range ipOf {
		localIP[ip] = name
	}
	rs := append([]workload.RemoteEndpoint(nil), remote...)
	sort.SliceStable(rs, func(i, j int) bool { return rs[i].Name < rs[j].Name })
	names, ips := map[string]int{}, map[netip.Addr]int{}
	var valid []workload.RemoteEndpoint
	for _, r := range rs {
		if r.Name == "" {
			errs = append(errs, fmt.Errorf("remote endpoint at %v: no name", r.PodIP))
			continue
		}
		if !r.PodIP.Is4() || r.PodIP.IsUnspecified() || !r.Node.Is4() || r.Node.IsUnspecified() {
			errs = append(errs, fmt.Errorf("%s (another node): pod IP %v on node %v: need IPv4 addresses", r.Name, r.PodIP, r.Node))
			continue
		}
		if _, here := ipOf[r.Name]; here {
			errs = append(errs, fmt.Errorf("%s: reported on node %v, but it is a pod of this node: left out", r.Name, r.Node))
			continue
		}
		if other, here := localIP[r.PodIP.As4()]; here {
			errs = append(errs, fmt.Errorf("%s (node %v): pod IP %v belongs to %s on this node: left out", r.Name, r.Node, r.PodIP, other))
			continue
		}
		names[r.Name]++
		ips[r.PodIP]++
		valid = append(valid, r)
	}
	var out []workload.RemoteEndpoint
	for _, r := range valid {
		switch {
		case names[r.Name] > 1:
			errs = append(errs, fmt.Errorf("%s (node %v): reported %d times: left out", r.Name, r.Node, names[r.Name]))
		case ips[r.PodIP] > 1:
			errs = append(errs, fmt.Errorf("%s (node %v): pod IP %v reported for %d containers: left out", r.Name, r.Node, r.PodIP, ips[r.PodIP]))
		case len(out) >= xpeerPodsMax:
			errs = append(errs, fmt.Errorf("%s (node %v): does not fit (netdp_xpeer_pods holds %d)", r.Name, r.Node, xpeerPodsMax))
		default:
			out = append(out, r)
		}
	}
	return out, errs
}

// claimEgress adds one endpoint's egress allows to the desired map: all of
// them, or, when they would overflow netdp_egress_allow, none (reported). A
// "dns" rule is UDP and TCP port 53 of its server. Rules with a DNS name are
// claimNames's, those with an IPv6 destination claimEgress6's.
func claimEgress(egress map[egressAllowKey]uint8, name string, podIP [4]byte, rules []workload.EgressRule) error {
	add := map[egressAllowKey]uint8{}
	for _, r := range rules {
		if r.Name != "" || r.IsIPv6() {
			continue
		}
		protos := []uint8{ipprotoUDP, ipprotoTCP}
		if r.Proto != workload.EgressDNS {
			proto, err := protoNumber(r.Proto)
			if err != nil {
				return fmt.Errorf("%s: egress %v: %w", name, r, err)
			}
			protos = []uint8{proto}
		}
		p := r.Prefix.Masked()
		if !p.Addr().Is4() {
			return fmt.Errorf("%s: egress %v: only IPv4", name, r)
		}
		for _, proto := range protos {
			k := egressAllowKey{
				Prefixlen: egressAllowFixedBits + uint32(p.Bits()),
				PodIP:     podIP, Proto: proto, Port: be16(r.Port), Dst: p.Addr().As4(),
			}
			add[k] |= uint8(p.Bits()) // the same key has the same bits
			if r.Proto == workload.EgressDNS && proto == ipprotoUDP {
				add[k] |= egressAllowTrusted | egressAllowTrusted6
			}
		}
	}
	if len(egress)+len(add) > egressAllowMax {
		return fmt.Errorf("%s: %d egress rules do not fit (netdp_egress_allow holds %d, %d in use)", name, len(add), egressAllowMax, len(egress))
	}
	for k, v := range add {
		egress[k] = v
	}
	return nil
}

// claimPodIP binds dest's pod IP to dest's veth. An IP already in owner stays
// with its first claimant and the claim is reported.
func claimPodIP(podVeth map[[4]byte]uint32, owner map[[4]byte]string, name string, dest podDest) error {
	if prev, taken := owner[dest.PodIP]; taken {
		return fmt.Errorf("%s: pod IP %v already belongs to %s", name, net.IP(dest.PodIP[:]), prev)
	}
	owner[dest.PodIP] = name
	podVeth[dest.PodIP] = dest.Ifindex
	return nil
}

// fencedVeths returns known plus every link named like a kscale CNI host veth
// (podnet.HostVethPrefix + 12 hex).
func fencedVeths(known map[string]int, links []netlink.Link) map[string]int {
	out := make(map[string]int, len(known))
	for name, idx := range known {
		out[name] = idx
	}
	for _, l := range links {
		a := l.Attrs()
		if podnet.IsHostVethName(a.Name) {
			out[a.Name] = a.Index
		}
	}
	return out
}

// claimPorts adds one endpoint's ports to the desired maps. A (proto, port)
// already in owner stays with its first claimant and the claim is reported.
func claimPorts(in map[portKey]podDest, out map[outKey]bool, owner map[portKey]string, name string, dest podDest, ports []workload.Port) []error {
	var errs []error
	for _, p := range ports {
		proto, err := protoNumber(p.Proto)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %s:%d: %w", name, p.Proto, p.Port, err))
			continue
		}
		k := portKey{Proto: proto, Port: be16(p.Port)}
		if prev, taken := owner[k]; taken {
			errs = append(errs, fmt.Errorf("%s: %s:%d already owned by %s", name, p.Proto, p.Port, prev))
			continue
		}
		owner[k] = name
		in[k] = dest
		out[outKey{PodIP: dest.PodIP, Proto: proto, Port: be16(p.Port)}] = true
	}
	return errs
}

// attachVethsLocked makes the egress attachments match d.veths, with the egress
// program that runs now (the object's, or the fence).
func (d *Datapath) attachVethsLocked() error {
	prog := d.egressProgLocked()
	if prog == nil {
		return nil
	}
	var errs []error
	for name, idx := range d.veths {
		if l, ok := d.vethLinks[name]; ok {
			if d.vethIdx[name] == idx {
				continue
			}
			// The veth was made again under the same name (a retried CNI
			// ADD): the old link went with the old veth.
			d.unpinVethLocked(name)
			_ = l.Close()
			delete(d.vethLinks, name)
		}
		// At the head of the chain: the CNI plugin's pod guard sits at its
		// tail (podnet.GuardPinDir), and only decides when nothing ahead of it
		// gave a verdict. Every verdict of netdp's programs ends the chain.
		tl, err := link.AttachTCX(link.TCXOptions{
			Interface: idx,
			Program:   prog,
			Attach:    ebpf.AttachTCXIngress,
			Anchor:    link.Head(),
		})
		if err != nil {
			errs = append(errs, fmt.Errorf("attach egress on %s: %w", name, err))
			continue
		}
		d.vethLinks[name] = tl
		d.vethIdx[name] = idx
		if err := d.pinVethLocked(name, tl); err != nil {
			errs = append(errs, fmt.Errorf("pin egress link of %s: %w", name, err))
		}
	}
	for name, l := range d.vethLinks {
		if _, ok := d.veths[name]; !ok {
			d.unpinVethLocked(name)
			_ = l.Close() // the veth is usually gone already (CNI DEL)
			delete(d.vethLinks, name)
			delete(d.vethIdx, name)
		}
	}
	return errors.Join(errs...)
}

// Counters sums the per-CPU counters (all zero with no object loaded).
func (d *Datapath) Counters() (map[string]uint64, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := map[string]uint64{}
	for i, name := range counterNames {
		out[name] = 0
		if d.coll == nil {
			continue
		}
		// An object built before a counter existed has a shorter array: that
		// counter stays 0 instead of failing every stats read on the node.
		if uint32(i) >= d.coll.Maps["netdp_counters"].MaxEntries() {
			continue
		}
		var per []uint64
		if err := d.coll.Maps["netdp_counters"].Lookup(uint32(i), &per); err != nil {
			return nil, err
		}
		for _, v := range per {
			out[name] += v
		}
	}
	return out, nil
}

// Metrics snapshots the counters and the steered-port count in the generated
// stat shape (reported via Stats and exported to prometheus). The counters live
// in the loaded object's maps, so they restart from zero with the agent and on
// every object swap.
func (d *Datapath) Metrics() (netdpmetrics.NetdpMetrics, error) {
	c, err := d.Counters()
	if err != nil {
		return netdpmetrics.NetdpMetrics{}, err
	}
	ports, err := d.Ports()
	if err != nil {
		return netdpmetrics.NetdpMetrics{}, err
	}
	var confirmed uint64
	if at, ok, err := d.Confirmed(); err != nil {
		return netdpmetrics.NetdpMetrics{}, err
	} else if ok {
		confirmed = uint64(at.Unix())
	}
	use, _ := d.SNATUse()
	d.mu.Lock()
	portsOpen := 0
	if d.runningLocked() != nil {
		portsOpen = d.snatPortsOpen
	}
	d.mu.Unlock()
	return netdpmetrics.NetdpMetrics{
		InSteeredTotal:         c["in_steered"],
		InNotLbSrcTotal:        c["in_not_lb_src"],
		InNoPortTotal:          c["in_no_port"],
		InErrTotal:             c["in_err"],
		OutSnatTotal:           c["out_snat"],
		OutErrTotal:            c["out_err"],
		OutLocalTotal:          c["out_local"],
		OutDeniedTotal:         c["out_denied"],
		OutNoFlowTotal:         c["out_no_flow"],
		OutEgressTotal:         c["out_egress"],
		OutEgressFullTotal:     c["out_egress_full"],
		InEgressTotal:          c["in_egress"],
		InEgressStaleTotal:     c["in_egress_stale"],
		PeerOutTotal:           c["peer_out"],
		PeerReplyTotal:         c["peer_reply"],
		InEgressIcmpTotal:      c["in_egress_icmp"],
		InEgressIcmpStaleTotal: c["in_egress_icmp_stale"],
		XpeerOutTotal:          c["xpeer_out"],
		XpeerReplyTotal:        c["xpeer_reply"],
		XpeerInTotal:           c["xpeer_in"],
		XpeerInReplyTotal:      c["xpeer_in_reply"],
		XpeerInDeniedTotal:     c["xpeer_in_denied"],
		XpeerTooBigTotal:       c["xpeer_too_big"],
		InVipIcmpTotal:         c["in_vip_icmp"],
		InVipIcmpStaleTotal:    c["in_vip_icmp_stale"],
		DnsLearnedTotal:        c["dns_learned"],
		DnsRefusedTotal:        c["dns_refused"],
		DnsFullTotal:           c["dns_full"],
		OutEgressExpiredTotal:  c["out_egress_expired"],
		InNoPodIp6Total:        c["in_no_pod_ip6"],
		DropUnrecordedTotal:    c["drop_unrecorded"],
		OutEgressLapsedTotal:   c["out_egress_lapsed"],
		DnsTruncatedTotal:      c["dns_truncated"],
		ConfirmedTimestamp:     confirmed,
		EgressUnrecordedTotal:  d.egressLog.Lost(),
		SteeredPorts:           uint64(len(ports)),

		EgressSessions:            uint64(use.Sessions),
		EgressSessionsCapacity:    uint64(use.SessionsMax),
		EgressShared:              uint64(use.Shared),
		EgressSharedCapacity:      uint64(use.SharedMax),
		EgressRemotePorts:         uint64(use.RemotePorts),
		EgressRemotePortsCapacity: uint64(use.RemotePortsMax),
		EgressPortsUnreserved:     uint64(portsOpen),
	}, nil
}

// Ports lists the steered ports (for logs/tests), sorted. It reports the desired
// state, so it is meaningful before an object is loaded too.
func (d *Datapath) Ports() ([]string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]string, 0, len(d.in))
	for k, v := range d.in {
		proto := "tcp"
		if k.Proto == ipprotoUDP {
			proto = "udp"
		}
		out = append(out, fmt.Sprintf("%s:%d->%v", proto, uint16(k.Port[0])<<8|uint16(k.Port[1]), net.IP(v.PodIP[:])))
	}
	sort.Strings(out)
	return out, nil
}

func be16(v uint16) [2]byte { return [2]byte{byte(v >> 8), byte(v)} }

// syncSet makes a map's key set equal want, every value = val.
func syncSet[K comparable, V any](m *ebpf.Map, want map[K]bool, val V) error {
	vals := make(map[K]V, len(want))
	for k := range want {
		vals[k] = val
	}
	return syncMap(m, vals)
}

// syncMap makes a map's contents equal want: stale keys deleted, the rest put.
func syncMap[K comparable, V any](m *ebpf.Map, want map[K]V) error {
	if err := pruneMap(m, want); err != nil {
		return err
	}
	var errs []error
	for k, v := range want {
		if err := m.Put(k, v); err != nil {
			var old V
			if !errors.Is(m.Lookup(k, &old), ebpf.ErrKeyNotExist) {
				err = notWithdrawn(err) // the value of before stays
			}
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// pruneMap deletes the keys of m that are not in want. Its error is ErrNotWithdrawn.
func pruneMap[K comparable, V any](m *ebpf.Map, want map[K]V) error {
	var stale []K
	var k K
	var v V
	it := m.Iterate()
	for it.Next(&k, &v) {
		if _, ok := want[k]; !ok {
			stale = append(stale, k)
		}
	}
	if err := it.Err(); err != nil {
		return notWithdrawn(err)
	}
	var errs []error
	for _, k := range stale {
		if err := m.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			errs = append(errs, err)
		}
	}
	return notWithdrawn(errors.Join(errs...))
}

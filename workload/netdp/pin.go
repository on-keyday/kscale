package netdp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/on-keyday/kscale/workload/podnet"
)

// A pinned Datapath (NewPinned) keeps what it runs in a bpffs directory, so the
// datapath outlives workloadagent: a restart, a crash or a deploy of the agent
// leaves the pods' VIP steering, egress and peer traffic running, and the
// restarted agent takes it over. The directory holds, while an object is
// loaded:
//
//   - link_nic, link_wg, link_veth_<host veth>: the tcx links (the ingress of
//     the NIC and of the WireGuard device, each pod veth's egress program). A pinned link stays attached when the
//     process that made it exits.
//   - link_gate_<host veth>: the gate of a pod whose local_ports name their
//     callers (localgate.go), whether or not an object is loaded.
//   - prog_netdp_ingress, prog_netdp_egress, prog_netdp_wg_ingress: the programs those links run, so
//     a restarted agent can put them back if swapping in a new object fails.
//   - map_<name>: every map of the object. The flow tables (flowTables) are
//     what a restart would otherwise lose: the egress SNAT sessions and the
//     VIP and peer flows. The desired-state maps are read back into the
//     Datapath's state, so the next object is filled with what the previous
//     agent had, not with the nothing a restarted agent knows.
//
// Close keeps the pins (it is what the agent's exit does); Unload removes them
// once the pods are fenced, and so does removing the directory (or unmounting
// it): the links go, and the CNI plugin's pod guard fences every pod.
//
// While the agent is down the datapath runs with the declarations it was
// given last, as it does while the agent runs and cannot reach the control
// plane, except for the egress of a pod that limits how old they may be
// (max_age.go). The datapath checks the declarations on every packet, so what the
// restarted agent learns applies to the connections already open, too.
const (
	pinNIC      = "link_nic"
	pinWG       = "link_wg"
	pinVethPfx  = "link_veth_"
	pinProgPfx  = "prog_"
	pinMapPfx   = "map_"
	pinTmpSufix = "_new"
)

// NewPinned is New for a Datapath whose links, programs and maps are pinned in
// dir (a directory on a bpffs, owned by this process's user and writable by no
// one else: whoever can write the pins can open the pods' egress). What a
// previous agent pinned there is taken over:
//
//   - When this agent can read every map back (the usual restart: the same
//     map layouts), the pinned object runs on as the loaded one: its maps take
//     the setters' writes and PodReady answers for it, before any object
//     arrives. Loaded reports it as "pinned:<dir>".
//   - Otherwise (a deploy that changes a map's layout, a pin missing, pins
//     of two objects left by an agent cut off while re-pinning), the
//     pinned links keep running what they ran, untouched, until LoadObject
//     swaps the new object in under them, carrying the flow tables it declares
//     alike; the state starts empty, as without pins, but for the NIC the
//     ingress link is on and whether encryption is required. Unload fences them.
//
// A pin that no longer names a live attachment (its veth went away, or was
// made again under the same name) is removed.
func NewPinned(logger *slog.Logger, dir string, opts ...Option) (*Datapath, error) {
	if err := checkPinDir(dir); err != nil {
		return nil, err
	}
	d := New(logger, opts...)
	d.pinDir = dir
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.adoptLocked(); err != nil {
		d.closeLocked()
		return nil, err
	}
	d.useTableLocked(d.runningLocked(), true)
	return d, nil
}

// checkPinDir creates dir (0700) if missing and refuses one that is not on a
// bpffs, not owned by this user, or writable by group or others.
func checkPinDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("netdp: pin dir: %w", err)
	}
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return fmt.Errorf("netdp: pin dir %s: %w", dir, err)
	}
	if st.Type != unix.BPF_FS_MAGIC {
		return fmt.Errorf("netdp: pin dir %s is not on a bpffs", dir)
	}
	var fst unix.Stat_t
	if err := unix.Stat(dir, &fst); err != nil {
		return fmt.Errorf("netdp: pin dir %s: %w", dir, err)
	}
	if int(fst.Uid) != os.Geteuid() {
		return fmt.Errorf("netdp: pin dir %s is owned by uid %d, not this process (%d)", dir, fst.Uid, os.Geteuid())
	}
	if fst.Mode&0o022 != 0 {
		return fmt.Errorf("netdp: pin dir %s is writable by group or others (mode %o)", dir, fst.Mode&0o777)
	}
	return nil
}

// adoptLocked takes over what dir holds (see NewPinned).
func (d *Datapath) adoptLocked() error {
	entries, err := os.ReadDir(d.pinDir)
	if err != nil {
		return fmt.Errorf("netdp: pin dir: %w", err)
	}
	progs, maps := map[string]*ebpf.Program{}, map[string]*ebpf.Map{}
	linkProgs := map[string]ebpf.ProgramID{} // pin name -> the program its link runs
	var stale []string
	for _, e := range entries {
		name, path := e.Name(), filepath.Join(d.pinDir, e.Name())
		switch {
		case strings.HasSuffix(name, pinTmpSufix):
			stale = append(stale, path) // a re-pin cut short
		case strings.HasPrefix(name, pinMapPfx):
			m, err := ebpf.LoadPinnedMap(path, nil)
			if err != nil {
				d.logger.Warn("netdp: pinned map not taken over", "pin", path, "error", err)
				stale = append(stale, path)
				continue
			}
			maps[strings.TrimPrefix(name, pinMapPfx)] = m
			d.pins[path] = m
		case strings.HasPrefix(name, pinProgPfx):
			p, err := ebpf.LoadPinnedProgram(path, nil)
			if err != nil {
				d.logger.Warn("netdp: pinned program not taken over", "pin", path, "error", err)
				stale = append(stale, path)
				continue
			}
			progs[strings.TrimPrefix(name, pinProgPfx)] = p
			d.pins[path] = p
		case name == pinNIC:
			l, idx, prog, err := loadPinnedTCX(path)
			if err == nil && idx == 0 {
				err = errors.New("its device is gone")
			}
			if err != nil {
				if l != nil {
					l.Close()
				}
				d.logger.Warn("netdp: pinned ingress link not taken over", "pin", path, "error", err)
				stale = append(stale, path)
				continue
			}
			d.nicLink, d.nicIdx = l, idx
			linkProgs[name] = prog
			d.pins[path] = l
		case name == pinWG:
			l, idx, prog, err := loadPinnedTCX(path)
			if err == nil && idx == 0 {
				err = errors.New("its device is gone")
			}
			if err != nil {
				if l != nil {
					l.Close()
				}
				d.logger.Warn("netdp: pinned WireGuard ingress link not taken over", "pin", path, "error", err)
				stale = append(stale, path)
				continue
			}
			d.wgLink, d.wgIdx = l, idx
			linkProgs[name] = prog
			d.pins[path] = l
		case strings.HasPrefix(name, pinVethPfx):
			veth := strings.TrimPrefix(name, pinVethPfx)
			l, idx, prog, err := loadPinnedTCX(path)
			if err == nil {
				err = checkVeth(veth, idx)
			}
			if err != nil {
				if l != nil {
					l.Close()
				}
				d.logger.Info("netdp: pinned egress link dropped", "veth", veth, "reason", err)
				stale = append(stale, path)
				continue
			}
			d.vethLinks[veth], d.vethIdx[veth], d.veths[veth] = l, int(idx), int(idx)
			linkProgs[name] = prog
			d.pins[path] = l
		case strings.HasPrefix(name, pinGatePfx):
			d.adoptGateLocked(name)
		default:
			d.logger.Warn("netdp: unknown pin left alone", "pin", path)
		}
	}
	for _, p := range stale {
		removePinFile(p)
	}
	coll := &ebpf.Collection{Programs: progs, Maps: maps}
	if len(progs) == 0 && len(maps) == 0 && d.nicLink == nil && len(d.vethLinks) == 0 {
		return nil // nothing pinned: a first start, or after Unload
	}
	d.adopted = true
	err = checkPinnedSet(coll, linkProgs)
	if err == nil {
		err = d.readBackLocked(coll)
	}
	if err != nil {
		// The links keep what they run; LoadObject swaps under them.
		d.frozen = coll
		// The next object must not send in the clear because this one's
		// state could not be read: the link alone says encryption is required.
		var ignored []error
		readArray(coll, xpeerCfg, &d.xcfg, &ignored)
		if d.wgLink != nil {
			d.xcfg = xpeerConfig{Required: 1, WGIfindex: d.wgIdx}
		}
		d.adoptWGLocked()
		d.adoptNICLocked()
		d.logger.Warn("netdp: pinned datapath runs on as it was, untouched, until an object loads (this agent cannot drive it)",
			"dir", d.pinDir, "links", len(d.vethLinks)+btoi(d.nicLink != nil), "error", err)
		return nil
	}
	d.coll, d.object = coll, "pinned:"+d.pinDir
	d.adoptedPeers = true
	d.holdAdoptedRemoteLocked()
	d.adoptWGLocked()
	d.adoptNICLocked()
	d.logger.Info("netdp: pinned datapath taken over", "dir", d.pinDir, "veths", len(d.vethLinks), "nic_ifindex", d.nicIdx,
		"ports", len(d.in), "egress_allows", len(d.egress))
	return nil
}

// adoptNICLocked binds the NIC the taken-over ingress link is attached to,
// as BindInterface would (the control plane rebinds it when it answers): a new
// object then runs on that link with that NIC and its SNAT source, also when
// it loads before the control plane answers.
func (d *Datapath) adoptNICLocked() {
	if d.nicLink == nil {
		return
	}
	l, err := netlink.LinkByIndex(int(d.nicIdx))
	if err != nil {
		d.logger.Warn("netdp: NIC of the pinned ingress link", "ifindex", d.nicIdx, "error", err)
		return
	}
	d.nic, d.cfg.NICIfindex = l.Attrs().Name, d.nicIdx
	if err := errors.Join(d.followNICLocked(), d.writeConfig()); err != nil {
		d.logger.Warn("netdp: NIC of the pinned ingress link", "interface", d.nic, "error", err)
	}
}

// Adopted reports whether what runs was taken over from a pinned datapath and
// no object has been loaded or unloaded since. dp_object unloads such a slot
// when the control plane does not declare it (dataplane.AdoptedSlot), as it
// would one it had loaded itself.
func (d *Datapath) Adopted() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.adopted
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// loadPinnedTCX opens the tcx link pinned at path and returns the ifindex it
// is attached to (0: its device is gone) and the program it runs.
func loadPinnedTCX(path string) (link.Link, uint32, ebpf.ProgramID, error) {
	l, err := link.LoadPinnedLink(path, nil)
	if err != nil {
		return nil, 0, 0, err
	}
	info, err := l.Info()
	if err != nil {
		return l, 0, 0, fmt.Errorf("link info: %w", err)
	}
	tcx := info.TCX()
	if tcx == nil {
		return l, 0, 0, fmt.Errorf("not a tcx link (type %v)", info.Type)
	}
	return l, tcx.Ifindex, info.Program, nil
}

// errVethGone marks a checkVeth error that says the pod veth is gone, as
// opposed to one that only says netlink could not answer.
var errVethGone = errors.New("pod veth is gone")

// checkVeth reports whether the pod veth called name exists and is the device
// at ifindex. Only what shows the veth is gone, or not the device the pin names,
// wraps errVethGone: an error of a netlink call that failed for another reason
// is returned as it is, because the veth may still be there and attached.
func checkVeth(name string, ifindex uint32) error {
	if !podnet.IsHostVethName(name) {
		return fmt.Errorf("%q is not a pod veth name: %w", name, errVethGone)
	}
	l, err := linkByName(name)
	if err != nil {
		var nf netlink.LinkNotFoundError
		if errors.As(err, &nf) {
			return fmt.Errorf("no link %q: %w", name, errVethGone)
		}
		return err
	}
	if ifindex == 0 || uint32(l.Attrs().Index) != ifindex {
		return fmt.Errorf("the link is attached to ifindex %d, the veth is %d: %w", ifindex, l.Attrs().Index, errVethGone)
	}
	return nil
}

// readBackMaps are the maps readBackLocked reads, and with the flow tables
// the maps checkPinnedSet requires the running programs to use.
var readBackMaps = []string{"netdp_config", "netdp_flow_cfg", "netdp_snat_cfg", "netdp_lb_srcs", "netdp_ports_in", "netdp_ports_out",
	"netdp_local_out", "netdp_local_addrs", "netdp_pod_veth", "netdp_egress_allow", "netdp_peer_ports", "netdp_peer_allow",
	"netdp_xpeer_ports", "netdp_xpeer_pods", xpeerCfg, mapNames, mapDNS, mapDNSCfg, "netdp_vip6", "netdp_pod_ip6",
	mapMaxAge, mapConfirmed, mapSNATPorts, mapAllow6, mapExcept6, mapLocalAddrs6, mapSNATCfg6}

// wgProgMaps are those of readBackMaps that netdp_wg_ingress reads.
var wgProgMaps = []string{"netdp_pod_veth", "netdp_peer_ports", "netdp_peer_allow", "netdp_xpeer_ports", "netdp_xpeer_pods", xpeerCfg}

// checkPinnedSet reports whether the pins are one object: every link runs the
// pinned program of its hook, and every pinned map the agent drives or carries
// is one those programs use. An agent cut off while it re-pinned a new object
// (or one whose re-pin failed) can leave pins of two objects behind; driving
// the old object's maps would not reach the programs that run, and a revoked
// allow would stay in force. So can an agent from before the WireGuard program,
// which re-pins all but that one: it goes on running on the maps of the object
// it came with. Such a set is taken over frozen.
func checkPinnedSet(coll *ebpf.Collection, linkProgs map[string]ebpf.ProgramID) error {
	ids := map[string]ebpf.ProgramID{}
	used, wgUsed := map[ebpf.MapID]bool{}, map[ebpf.MapID]bool{}
	for _, name := range []string{"netdp_ingress", "netdp_egress", wgProg} {
		p := coll.Programs[name]
		if p == nil && name == wgProg {
			continue // an object built before it
		}
		if p == nil {
			return fmt.Errorf("program %s is not pinned", name)
		}
		info, err := p.Info()
		if err != nil {
			return fmt.Errorf("program %s: %w", name, err)
		}
		id, ok := info.ID()
		mapIDs, ok2 := info.MapIDs()
		if !ok || !ok2 {
			return fmt.Errorf("program %s: the kernel does not report its ID and maps", name)
		}
		ids[name] = id
		for _, m := range mapIDs {
			if name == wgProg {
				wgUsed[m] = true
			} else {
				used[m] = true
			}
		}
	}
	for pin, prog := range linkProgs {
		want := ids["netdp_egress"]
		switch pin {
		case pinNIC:
			want = ids["netdp_ingress"]
		case pinWG:
			want = ids[wgProg]
		}
		if prog != want {
			return fmt.Errorf("%s runs program %d, not the pinned one (%d)", pin, prog, want)
		}
	}
	for _, name := range append(append([]string(nil), readBackMaps...), flowTables...) {
		m := coll.Maps[name]
		if m == nil {
			continue
		}
		info, err := m.Info()
		if err != nil {
			return fmt.Errorf("map %s: %w", name, err)
		}
		if id, ok := info.ID(); !ok || !used[id] {
			return fmt.Errorf("pinned map %s is not one the pinned programs use", name)
		} else if coll.Programs[wgProg] != nil && slices.Contains(wgProgMaps, name) && !wgUsed[id] {
			return fmt.Errorf("pinned map %s is not the one %s uses", name, wgProg)
		}
	}
	return nil
}

// readBackLocked fills the desired state from the pinned object's maps. It
// fails when a program is missing or a map this package drives is missing
// or has another layout than the Go mirror it is read with: the agent could
// not then drive the pinned object. A map the object does not declare (one
// built before it) leaves its part of the state empty, as fillMaps does.
func (d *Datapath) readBackLocked(coll *ebpf.Collection) error {
	for _, p := range requiredProgs {
		if coll.Programs[p] == nil {
			return fmt.Errorf("program %s is not pinned", p)
		}
	}
	for _, m := range requiredMaps {
		if coll.Maps[m] == nil {
			return fmt.Errorf("map %s is not pinned", m)
		}
	}
	// Into a blank state first: a read that fails leaves d's state as New
	// made it.
	s := blank(d.logger)
	var errs []error
	readArray(coll, "netdp_config", &s.cfg, &errs)
	readArray(coll, "netdp_vip6", &s.vip6, &errs)
	readHash(coll, "netdp_pod_ip6", &s.podIP6, &errs)
	readArray(coll, "netdp_flow_cfg", &s.flow, &errs)
	readArray(coll, "netdp_snat_cfg", &s.snat, &errs)
	readSet(coll, "netdp_lb_srcs", &s.lbSrcs, &errs)
	readHash(coll, "netdp_ports_in", &s.in, &errs)
	readSet(coll, "netdp_ports_out", &s.out, &errs)
	readSet(coll, "netdp_local_out", &s.local, &errs)
	readSet(coll, "netdp_local_addrs", &s.localAddrs, &errs)
	readHash(coll, "netdp_pod_veth", &s.podVeth, &errs)
	readHash(coll, "netdp_egress_allow", &s.egress, &errs)
	readHash(coll, mapAllow6, &s.egress6, &errs)
	readSet(coll, mapLocalAddrs6, &s.localAddrs6, &errs)
	readArray(coll, mapSNATCfg6, &s.snat6, &errs)
	except6 := map[egressExcept6Key]egressExcept{}
	readHash(coll, mapExcept6, &except6, &errs)
	readHash(coll, mapMaxAge, &s.maxAge, &errs)
	readArray(coll, mapConfirmed, &s.confirmed, &errs)
	readHash(coll, mapSNATPorts, &s.snatBlocks, &errs)
	readHash(coll, mapNames, &s.names, &errs)
	readSet(coll, mapDNS, &s.dns, &errs)
	dns := s.dnsCfg // the bounds are this agent's
	readArray(coll, mapDNSCfg, &dns, &errs)
	readHash(coll, "netdp_peer_ports", &s.peerIn, &errs)
	readSet(coll, "netdp_peer_allow", &s.peerAllow, &errs)
	readHash(coll, "netdp_xpeer_ports", &s.xpeerIn, &errs)
	readHash(coll, "netdp_xpeer_pods", &s.xpeerPods, &errs)
	readArray(coll, xpeerCfg, &s.xcfg, &errs)
	if err := errors.Join(errs...); err != nil {
		return err
	}
	d.cfg, d.flow, d.snat, d.lbSrcs = s.cfg, s.flow, s.snat, s.lbSrcs
	d.in, d.out, d.local, d.localAddrs, d.podVeth, d.egress = s.in, s.out, s.local, s.localAddrs, s.podVeth, s.egress
	d.egress6, d.localAddrs6, d.snat6 = s.egress6, s.localAddrs6, s.snat6
	// The ranges alone do not say that the networks of the node are among them: the agent
	// writes the built-in ones without knowing any. The source does (refreshSNAT6Locked).
	if s.snat6 != (snat6Cfg{}) {
		d.nets6 = []netip.Prefix{}
		fixed := builtinExcepts()
		for k := range except6 {
			p := netip.PrefixFrom(netip.AddrFrom16(k.Dst), int(k.Prefixlen))
			if _, fixed := fixed[p]; !fixed {
				d.nets6 = append(d.nets6, p)
			}
		}
	}
	d.names, d.dns = s.names, s.dns
	// The allows just read may be without the mark, from an agent that did not know it:
	// they go so into the next object, until SetEndpoints makes them.
	d.dnsCfg.Marked = dns.Marked
	d.maxAge, d.confirmed = s.maxAge, s.confirmed
	d.snatBlocks = s.snatBlocks
	d.vip6, d.podIP6 = s.vip6, s.podIP6
	d.peerIn, d.peerAllow, d.xpeerIn, d.xpeerPods = s.peerIn, s.peerAllow, s.xpeerIn, s.xpeerPods
	d.xcfg = s.xcfg
	return nil
}

// sameSize reports whether m's key and value are K and V as the kernel holds
// them (a per-CPU value is not read back).
func sameSize[K, V any](m *ebpf.Map) error {
	var k K
	var v V
	if ks, vs := binary.Size(k), binary.Size(v); m.KeySize() != uint32(ks) || m.ValueSize() != uint32(vs) {
		return fmt.Errorf("key/value %d/%d bytes, this agent reads %d/%d", m.KeySize(), m.ValueSize(), ks, vs)
	}
	return nil
}

func readArray[V any](coll *ebpf.Collection, name string, out *V, errs *[]error) {
	m := coll.Maps[name]
	if m == nil {
		return
	}
	if err := sameSize[uint32, V](m); err != nil {
		*errs = append(*errs, fmt.Errorf("%s: %w", name, err))
		return
	}
	var v V
	if err := m.Lookup(uint32(0), &v); err != nil {
		*errs = append(*errs, fmt.Errorf("%s: %w", name, err))
		return
	}
	*out = v
}

func readHash[K comparable, V any](coll *ebpf.Collection, name string, out *map[K]V, errs *[]error) {
	m := coll.Maps[name]
	if m == nil {
		return
	}
	if err := sameSize[K, V](m); err != nil {
		*errs = append(*errs, fmt.Errorf("%s: %w", name, err))
		return
	}
	got := map[K]V{}
	var k K
	var v V
	it := m.Iterate()
	for it.Next(&k, &v) {
		got[k] = v
	}
	if err := it.Err(); err != nil {
		*errs = append(*errs, fmt.Errorf("%s: %w", name, err))
		return
	}
	*out = got
}

func readSet[K comparable](coll *ebpf.Collection, name string, out *map[K]bool, errs *[]error) {
	var vals map[K]uint8
	readHash(coll, name, &vals, errs)
	if vals == nil {
		return // not declared, or not readable (reported)
	}
	got := make(map[K]bool, len(vals))
	for k := range vals {
		got[k] = true
	}
	*out = got
}

// pinObjectLocked pins the loaded object's programs and maps, replacing what
// was pinned before, and removes the pins of maps it does not have. It then
// pins every link (pinLinksLocked).
func (d *Datapath) pinObjectLocked() error {
	if d.pinDir == "" || d.coll == nil {
		return nil
	}
	var errs []error
	for _, p := range []string{"netdp_ingress", "netdp_egress"} {
		errs = append(errs, d.pinReplace(d.coll.Programs[p], filepath.Join(d.pinDir, pinProgPfx+p)))
	}
	if p, path := d.coll.Programs[wgProg], filepath.Join(d.pinDir, pinProgPfx+wgProg); p != nil {
		errs = append(errs, d.pinReplace(p, path))
	} else {
		d.removePin(path) // of an earlier object
	}
	for name, m := range d.coll.Maps {
		errs = append(errs, d.pinReplace(m, filepath.Join(d.pinDir, pinMapPfx+name)))
	}
	if entries, err := os.ReadDir(d.pinDir); err == nil {
		for _, e := range entries {
			name := e.Name()
			if mn, ok := strings.CutPrefix(name, pinMapPfx); ok && d.coll.Maps[mn] == nil {
				d.removePin(filepath.Join(d.pinDir, name))
			}
		}
	} else {
		errs = append(errs, err)
	}
	errs = append(errs, d.pinLinksLocked())
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("netdp: pin: %w", err)
	}
	return nil
}

// pinLinksLocked pins the links of the NIC, the WireGuard device and every veth, while an object
// runs on them (the fence is never pinned: after Unload the pod guard takes
// over when the agent exits).
func (d *Datapath) pinLinksLocked() error {
	if d.pinDir == "" || d.coll == nil {
		return nil
	}
	var errs []error
	if d.nicLink != nil {
		errs = append(errs, d.pinReplace(d.nicLink, filepath.Join(d.pinDir, pinNIC)))
	}
	errs = append(errs, d.pinWGLocked())
	for name, l := range d.vethLinks {
		errs = append(errs, d.pinReplace(l, filepath.Join(d.pinDir, pinVethPfx+name)))
	}
	return errors.Join(errs...)
}

// pinVethLocked pins one new veth link, while an object runs.
func (d *Datapath) pinVethLocked(name string, l link.Link) error {
	if d.pinDir == "" || d.coll == nil {
		return nil
	}
	return d.pinReplace(l, filepath.Join(d.pinDir, pinVethPfx+name))
}

// pinNICLocked pins the NIC's new link, while an object runs.
func (d *Datapath) pinNICLocked() error {
	if d.pinDir == "" || d.coll == nil || d.nicLink == nil {
		return nil
	}
	return d.pinReplace(d.nicLink, filepath.Join(d.pinDir, pinNIC))
}

// pinWGLocked pins the WireGuard device's link, while an object runs.
func (d *Datapath) pinWGLocked() error {
	if d.pinDir == "" || d.coll == nil || d.wgLink == nil {
		return nil
	}
	return d.pinReplace(d.wgLink, filepath.Join(d.pinDir, pinWG))
}

// unpinVethLocked and unpinNICLocked remove a link's pin, before the link is
// closed (closing it then detaches it).
func (d *Datapath) unpinVethLocked(name string) {
	if d.pinDir != "" {
		d.removePin(filepath.Join(d.pinDir, pinVethPfx+name))
	}
}

func (d *Datapath) unpinNICLocked() {
	if d.pinDir != "" {
		d.removePin(filepath.Join(d.pinDir, pinNIC))
	}
}

// unpinAllLocked removes every pin this package makes in the directory.
func (d *Datapath) unpinAllLocked() {
	if d.pinDir == "" {
		return
	}
	entries, err := os.ReadDir(d.pinDir)
	if err != nil {
		d.logger.Warn("netdp: unpin", "dir", d.pinDir, "error", err)
		return
	}
	for _, e := range entries {
		n := e.Name()
		if n == pinNIC || n == pinWG || strings.HasPrefix(n, pinVethPfx) || strings.HasPrefix(n, pinProgPfx) || strings.HasPrefix(n, pinMapPfx) {
			d.removePin(filepath.Join(d.pinDir, n))
		}
	}
}

// pinner is what can be pinned: a program, a map or a link.
type pinner interface {
	Pin(string) error
	Unpin() error
}

// pinReplace pins obj at path unless it is pinned there already, replacing
// whatever path pinned before: pinned beside it first, then renamed over it,
// so path never goes missing in between. d.pins records what this process
// pinned (or took over) where, and removePin forgets it.
func (d *Datapath) pinReplace(obj pinner, path string) error {
	if obj == nil || d.pins[path] == obj {
		return nil
	}
	tmp := path + pinTmpSufix
	removePinFile(tmp)
	if err := obj.Pin(tmp); err != nil {
		return fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	if err := os.Rename(tmp, path); err != nil {
		removePinFile(tmp)
		return fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	// cilium/ebpf still records tmp as where obj is pinned, and would take a
	// later Pin(tmp) as done already (after Unload removed path, say): clear
	// the record (tmp is gone, so nothing is removed).
	_ = obj.Unpin()
	d.pins[path] = obj
	return nil
}

// removePin unlinks a pin; the object goes once nothing else holds it.
func (d *Datapath) removePin(path string) {
	delete(d.pins, path)
	removePinFile(path)
}

func removePinFile(path string) {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		slog.Default().Warn("netdp: remove pin", "pin", path, "error", err)
	}
}

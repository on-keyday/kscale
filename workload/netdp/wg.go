package netdp

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/on-keyday/kscale/internal/ebpfobj"
	"github.com/on-keyday/kscale/workload"
)

// Encrypted peer connections across nodes (RequireEncryption). The packets
// between two nodes then go through one WireGuard device per node instead of
// IPIP. The device is only the transport: the datapath redirects a packet into
// it after the same checks as for IPIP, and netdp_wg_ingress makes the same
// checks on what it decrypts. No route or address points at it.
//
//   - A node is its public key (workload.RemoteEndpoint.NodeKey). The
//     AllowedIPs of a key are the /32 of each pod netdp_xpeer_pods places on
//     that node, no more: the device accepts a pod's address as a source only
//     from the key of its node, and encrypts to that key only.
//   - Required means required: a container whose node has no usable key is left
//     out and reported, IPIP to a pod is dropped, and an object that cannot
//     encrypt is refused. Nothing falls back to IPIP.
//   - The private key is made here and lives only in the kernel's device. The
//     device outlives the agent, so a restarted agent finds the same key and
//     the other nodes notice nothing; a reboot makes a new one.

const (
	// wgDevice is the WireGuard device this package owns.
	wgDevice = "kscale-wg"
	// wgOverhead is what WireGuard adds to a packet over IPv4: the outer IPv4
	// (20) and UDP (8) headers, its data header (16) and the tag (16).
	wgOverhead = 60
	// wgDefaultMTU is the device's MTU while no NIC is bound: 1500 - wgOverhead.
	wgDefaultMTU = 1500 - wgOverhead

	// wgKeepalive makes the device greet a peer as soon as it is added. A node
	// that dropped a peer and added it again (an agent restarted without pins)
	// has lost the session; without the greeting the other node goes on using
	// it, unanswered, for the 15 s WireGuard takes to doubt it.
	wgKeepalive = 25 * time.Second

	wgProg   = "netdp_wg_ingress"
	xpeerCfg = "netdp_xpeer_cfg"
)

// xpeerConfig mirrors struct xpeer_cfg.
type xpeerConfig struct {
	Required  uint32
	WGIfindex uint32
}

// wgPeer is one node as the device should know it.
type wgPeer struct {
	node netip.Addr
	pods map[netip.Addr]bool
}

// canEncrypt reports whether an object has what RequireEncryption needs.
func canEncrypt(coll *ebpf.Collection) error {
	if coll.Maps[xpeerCfg] == nil || coll.Programs[wgProg] == nil {
		return fmt.Errorf("the object has no %s or %s (built before encryption across nodes)", xpeerCfg, wgProg)
	}
	return nil
}

// RequireEncryption makes peer connections across nodes go through WireGuard
// only, and returns this node's public key, which the other nodes need
// (workload.RemoteEndpoint.NodeKey there). Every node listens on the same UDP
// port. It takes over the device and key a previous agent left. Calling it again
// is harmless.
//
// With a running object that cannot encrypt it changes nothing and fails.
// After any other failure encryption stays required, so the connections across
// nodes are closed, not in the clear; call it again to retry.
func (d *Datapath) RequireEncryption(port uint16) (workload.NodeKey, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if port == 0 {
		return workload.NodeKey{}, errors.New("netdp: encryption: no UDP port")
	}
	if r := d.runningLocked(); r != nil {
		if err := canEncrypt(r); err != nil {
			return workload.NodeKey{}, fmt.Errorf("netdp: encryption: %w", err)
		}
	}
	d.xcfg.Required, d.wgPort = 1, port
	// First of all: from here on nothing leaves in IPIP, whatever fails below.
	if err := d.writeXPeerCfgLocked(); err != nil {
		return workload.NodeKey{}, err
	}
	idx, key, err := setupWGDevice(port)
	if err != nil {
		return workload.NodeKey{}, fmt.Errorf("netdp: encryption: %w", err)
	}
	d.xcfg.WGIfindex, d.wgKey = idx, key
	if err := errors.Join(d.refreshWGMTULocked(), d.attachWGLocked(), d.writeXPeerCfgLocked()); err != nil {
		return workload.NodeKey{}, err
	}
	// The remote endpoints known so far, now by their keys. What is left out is
	// a matter of the declarations, not a failure to encrypt.
	if err := d.applyRemoteLocked(); err != nil {
		d.logger.Warn("netdp: encryption: remote endpoints", "error", err)
	}
	// Whether the device took them is one: ask again (nothing is written when
	// it did).
	if err := d.syncWGLocked(); err != nil {
		return workload.NodeKey{}, err
	}
	return key, nil
}

// DisableEncryption goes back to IPIP and removes the device with its key, also
// one that an earlier agent left. When it fails, encryption stays required;
// call it again to retry.
func (d *Datapath) DisableEncryption() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	was := d.xcfg
	d.closeWGLocked()
	l, err := netlink.LinkByName(wgDevice)
	if err == nil && l.Type() == "wireguard" {
		err = netlink.LinkDel(l)
	}
	if err != nil && !errors.As(err, new(netlink.LinkNotFoundError)) {
		return fmt.Errorf("netdp: remove %s: %w", wgDevice, err)
	}
	if was.Required == 0 {
		return nil
	}
	d.xcfg = xpeerConfig{}
	if err := d.writeXPeerCfgLocked(); err != nil {
		d.xcfg = xpeerConfig{Required: 1} // the device is gone: closed
		return err
	}
	d.wgKey, d.wgPort = workload.NodeKey{}, 0
	return d.applyRemoteLocked()
}

// checkWGLocked brings the state in line with the device in the kernel. A
// device that exists means that encryption is required, whether or not this
// agent has been told yet: only DisableEncryption removes it. One that someone
// else removed leaves nothing to send through: the connections across nodes stay
// closed until RequireEncryption makes it again, and nothing else is held up.
func (d *Datapath) checkWGLocked() {
	if d.xcfg.WGIfindex != 0 {
		_, err := netlink.LinkByIndex(int(d.xcfg.WGIfindex))
		if !errors.As(err, new(netlink.LinkNotFoundError)) {
			return
		}
		d.logger.Warn("netdp: the WireGuard device is gone: no peer connection across nodes until encryption is set up again")
		d.closeWGLocked()
		d.xcfg.WGIfindex = 0
		if err := d.writeXPeerCfgLocked(); err != nil {
			d.logger.Warn("netdp: encryption", "error", err)
		}
		return
	}
	if d.xcfg.Required != 0 {
		return
	}
	l, err := netlink.LinkByName(wgDevice)
	if err != nil || l.Type() != "wireguard" {
		return
	}
	d.xcfg.Required = 1
	if err := guardWGDevice(l); err != nil {
		d.logger.Warn("netdp: WireGuard device of an earlier agent not taken over", "error", err)
		return
	}
	d.xcfg.WGIfindex = uint32(l.Attrs().Index)
	d.adoptWGLocked()
}

// syncAcrossLocked writes where the pods of other nodes are: to the device
// first, then to the loaded object. If the device does not take it, it may
// still trust a key that is no longer a node's, so the object gets no pod of
// another node at all and the connections across nodes are closed.
func (d *Datapath) syncAcrossLocked() error {
	if err := d.syncWGLocked(); err != nil {
		return errors.Join(err, syncXPeers(d.coll, nil, nil))
	}
	return syncXPeers(d.coll, d.xpeerIn, d.xpeerPods)
}

// writeXPeerCfgLocked writes the transport into the object that runs (one
// taken over frozen too: it must not go on in the clear).
func (d *Datapath) writeXPeerCfgLocked() error {
	r := d.runningLocked()
	if r == nil {
		return nil
	}
	return syncXPeerCfg(r, d.xcfg)
}

// syncXPeerCfg sets how packets between the nodes travel. An object that knows
// only IPIP will do unless encryption is required.
func syncXPeerCfg(coll *ebpf.Collection, xc xpeerConfig) error {
	if xc.Required != 0 {
		if err := canEncrypt(coll); err != nil {
			return &ebpfobj.Error{Err: fmt.Errorf("netdp: encryption is required: %w", err)}
		}
	}
	m := coll.Maps[xpeerCfg]
	if m == nil {
		return nil
	}
	return m.Put(uint32(0), xc)
}

// setupWGDevice makes (or takes over) the device, listening on port, and
// returns its ifindex and public key. It leaves a new device down.
func setupWGDevice(port uint16) (uint32, workload.NodeKey, error) {
	var none workload.NodeKey
	l, err := netlink.LinkByName(wgDevice)
	if errors.As(err, new(netlink.LinkNotFoundError)) {
		if err := netlink.LinkAdd(&netlink.Wireguard{LinkAttrs: netlink.LinkAttrs{Name: wgDevice}}); err != nil {
			return 0, none, fmt.Errorf("add WireGuard device: %w", err)
		}
		l, err = netlink.LinkByName(wgDevice)
	}
	if err != nil {
		return 0, none, fmt.Errorf("device %s: %w", wgDevice, err)
	}
	if l.Type() != "wireguard" {
		return 0, none, fmt.Errorf("device %s is a %s, not WireGuard", wgDevice, l.Type())
	}
	if err := guardWGDevice(l); err != nil {
		return 0, none, err
	}
	c, err := wgctrl.New()
	if err != nil {
		return 0, none, err
	}
	defer c.Close()
	dev, err := c.Device(wgDevice)
	if err != nil {
		return 0, none, fmt.Errorf("read %s: %w", wgDevice, err)
	}
	var cfg wgtypes.Config
	key := dev.PrivateKey
	if key == (wgtypes.Key{}) {
		if key, err = wgtypes.GeneratePrivateKey(); err != nil {
			return 0, none, err
		}
		cfg.PrivateKey = &key
	}
	if p := int(port); dev.ListenPort != p {
		cfg.ListenPort = &p
	}
	if cfg.PrivateKey != nil || cfg.ListenPort != nil {
		if err := c.ConfigureDevice(wgDevice, cfg); err != nil {
			return 0, none, fmt.Errorf("configure %s: %w", wgDevice, err)
		}
	}
	return uint32(l.Attrs().Index), workload.NodeKey(key.PublicKey()), nil
}

// guardWGDevice makes the node's stack drop whatever the device l decrypts and
// netdp_wg_ingress does not take (strictWGSource), or takes the device down:
// one that an earlier agent left up must not go on unguarded.
func guardWGDevice(l netlink.Link) error {
	err := strictWGSource()
	if err == nil {
		return nil
	}
	if derr := netlink.LinkSetDown(l); derr != nil {
		err = errors.Join(err, fmt.Errorf("%s down: %w", wgDevice, derr))
	}
	return err
}

// strictWGSource turns strict reverse path filtering (RFC 3704) on for the
// device and fails unless it is in force. A tcx link goes with the process that
// made it unless it is pinned, and the device does not: without the program,
// what the device decrypts goes to the node's own stack. The strict filter
// refuses every source whose route does not lead back through the device, and
// no route does. The loose one (2) is not enough: it takes any source with a
// route, the default route included, as soon as someone gives the device an
// address. The stack uses the larger of the device's value and conf/all's, so
// all=2 makes strict impossible.
func strictWGSource() error {
	const conf = "/proc/sys/net/ipv4/conf/"
	path := conf + wgDevice + "/rp_filter"
	werr := os.WriteFile(path, []byte("1"), 0)
	mode := 0
	for _, p := range []string{path, conf + "all/rp_filter"} {
		b, err := os.ReadFile(p)
		if err != nil {
			return fmt.Errorf("reverse path filtering on %s: %w", wgDevice, errors.Join(err, werr))
		}
		v, err := strconv.Atoi(strings.TrimSpace(string(b)))
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		mode = max(mode, v)
	}
	if mode == 1 {
		return nil
	}
	err := fmt.Errorf("reverse path filtering on %s is %d (the larger of its rp_filter and conf.all's), not strict (1)", wgDevice, mode)
	if werr != nil {
		err = fmt.Errorf("%w: %w", err, werr)
	}
	return err
}

// refreshWGMTULocked keeps the device's MTU at what fits the bound NIC's.
func (d *Datapath) refreshWGMTULocked() error {
	if d.xcfg.WGIfindex != 0 {
		d.checkWGLocked()
	}
	if d.xcfg.WGIfindex == 0 {
		return nil
	}
	want := wgDefaultMTU
	if d.nic != "" {
		nic, err := netlink.LinkByName(d.nic)
		if err != nil {
			return fmt.Errorf("netdp: encryption: interface %q: %w", d.nic, err)
		}
		want = nic.Attrs().MTU - wgOverhead
	}
	l, err := netlink.LinkByIndex(int(d.xcfg.WGIfindex))
	if err != nil {
		return fmt.Errorf("netdp: encryption: %s: %w", wgDevice, err)
	}
	if l.Attrs().MTU == want {
		return nil
	}
	if err := netlink.LinkSetMTU(l, want); err != nil {
		return fmt.Errorf("netdp: encryption: MTU %d on %s: %w", want, wgDevice, err)
	}
	return nil
}

// attachWGLocked runs the loaded object's program on the device and then brings
// the device up. Without an object it does nothing (LoadObject calls it).
func (d *Datapath) attachWGLocked() error {
	idx := d.xcfg.WGIfindex
	if d.coll == nil || d.xcfg.Required == 0 || idx == 0 {
		return nil
	}
	if d.wgLink != nil && d.wgIdx != idx {
		d.closeWGLocked() // the device was made again
	}
	if d.wgLink == nil {
		tl, err := link.AttachTCX(link.TCXOptions{Interface: int(idx), Program: d.coll.Programs[wgProg], Attach: ebpf.AttachTCXIngress})
		if err != nil {
			return fmt.Errorf("netdp: attach ingress on %s: %w", wgDevice, err)
		}
		d.wgLink, d.wgIdx = tl, idx
		if err := d.pinWGLocked(); err != nil {
			d.logger.Warn("netdp: WireGuard ingress link not pinned: it will not outlive this agent", "error", err)
		}
	}
	l, err := netlink.LinkByIndex(int(idx))
	if err != nil {
		return fmt.Errorf("netdp: %s: %w", wgDevice, err)
	}
	if err := guardWGDevice(l); err != nil {
		return fmt.Errorf("netdp: encryption: %w", err)
	}
	if err := netlink.LinkSetUp(l); err != nil {
		return fmt.Errorf("netdp: %s up (UDP port %d): %w", wgDevice, d.wgPort, err)
	}
	return nil
}

// closeWGLocked detaches the device's program (its pin first), with the device
// down: nothing is decrypted then. attachWGLocked brings it up again.
func (d *Datapath) closeWGLocked() {
	if d.wgLink == nil {
		return
	}
	if l, err := netlink.LinkByIndex(int(d.wgIdx)); err == nil {
		if err := netlink.LinkSetDown(l); err != nil {
			d.logger.Warn("netdp: WireGuard device down", "error", err)
		}
	}
	if d.pinDir != "" {
		d.removePin(filepath.Join(d.pinDir, pinWG))
	}
	_ = d.wgLink.Close()
	d.wgLink, d.wgIdx = nil, 0
}

// adoptWGLocked picks up the key and port of a device that an earlier agent set
// up, so its peers can be kept in step before RequireEncryption is called again
// (or if it never is: only DisableEncryption ends the mode).
func (d *Datapath) adoptWGLocked() {
	if d.xcfg.Required == 0 {
		return
	}
	err := func() error {
		c, err := wgctrl.New()
		if err != nil {
			return err
		}
		defer c.Close()
		dev, err := c.Device(wgDevice)
		if err != nil {
			return err
		}
		d.wgKey, d.wgPort = workload.NodeKey(dev.PublicKey), uint16(dev.ListenPort)
		return d.attachWGLocked()
	}()
	if err != nil {
		d.logger.Warn("netdp: WireGuard device of an earlier agent: no peer connection across nodes until encryption is set up again", "error", err)
	}
}

// remotesLocked returns the remote endpoints to claim peer ports for: all of
// them in IPIP; when encryption is required, those whose node has a usable key.
func (d *Datapath) remotesLocked() ([]workload.RemoteEndpoint, []error) {
	if d.xcfg.Required == 0 {
		return d.remote, nil
	}
	return keyedRemotes(d.remote, d.wgKey)
}

// keyedRemotes returns the endpoints of rs whose node can be told by its key,
// and one error per node that cannot: no key, this node's own key, two keys for
// one node, or one key for two nodes (all of those nodes are left out: the key
// would let either speak for the other).
func keyedRemotes(rs []workload.RemoteEndpoint, own workload.NodeKey) ([]workload.RemoteEndpoint, []error) {
	keys := map[netip.Addr]map[workload.NodeKey]bool{}
	nodes := map[workload.NodeKey]map[netip.Addr]bool{}
	for _, r := range rs {
		if keys[r.Node] == nil {
			keys[r.Node] = map[workload.NodeKey]bool{}
		}
		if nodes[r.NodeKey] == nil {
			nodes[r.NodeKey] = map[netip.Addr]bool{}
		}
		keys[r.Node][r.NodeKey], nodes[r.NodeKey][r.Node] = true, true
	}
	bad := map[netip.Addr]string{}
	for node, ks := range keys {
		for k := range ks {
			switch {
			case k == (workload.NodeKey{}):
				bad[node] = "has no key"
			case k == own:
				bad[node] = "reports this node's own key"
			case len(nodes[k]) > 1:
				bad[node] = "shares its key with another node"
			case len(ks) > 1 && bad[node] == "":
				bad[node] = "is reported with several keys"
			}
		}
	}
	var errs []error
	for node, why := range bad {
		errs = append(errs, fmt.Errorf("node %v %s, and encryption is required: its containers are left out", node, why))
	}
	sort.Slice(errs, func(i, j int) bool { return errs[i].Error() < errs[j].Error() })
	var out []workload.RemoteEndpoint
	for _, r := range rs {
		if bad[r.Node] == "" {
			out = append(out, r)
		}
	}
	return out, errs
}

// wantWGPeers is what the device should hold for the placements xpods, with the
// nodes' keys taken from rs (keyedRemotes' result).
func wantWGPeers(rs []workload.RemoteEndpoint, xpods map[[4]byte][4]byte) map[workload.NodeKey]wgPeer {
	keyOf := map[netip.Addr]workload.NodeKey{}
	for _, r := range rs {
		keyOf[r.Node] = r.NodeKey
	}
	want := map[workload.NodeKey]wgPeer{}
	for ip, n := range xpods {
		node := netip.AddrFrom4(n)
		key, ok := keyOf[node]
		if !ok {
			continue
		}
		p, ok := want[key]
		if !ok {
			p = wgPeer{node: node, pods: map[netip.Addr]bool{}}
			want[key] = p
		}
		p.pods[netip.AddrFrom4(ip)] = true
	}
	return want
}

// syncWGLocked makes the device's peers match the placements in xpeerPods. Only
// what differs is written: a peer whose AllowedIPs are being replaced drops
// packets for a moment.
// While a taken-over datapath's placements are held (adoptedRemote), their keys
// are not known here and the device keeps the peers it has.
func (d *Datapath) syncWGLocked() error {
	if d.xcfg.Required == 0 || d.xcfg.WGIfindex == 0 {
		return nil
	}
	// Again: a host's sysctl settings may be applied to a new device after it
	// was made (systemd does so from udev). The program runs, so a failure
	// closes nothing yet; it is what a crash would then expose.
	if err := strictWGSource(); err != nil {
		d.logger.Warn("netdp: encryption: should this agent stop unpinned, the node itself would take what the device decrypts", "error", err)
	}
	if d.adoptedRemote != nil || d.adoptedPeers {
		return nil
	}
	rs, _ := d.remotesLocked() // reported by the caller
	want := wantWGPeers(rs, d.xpeerPods)
	c, err := wgctrl.New()
	if err != nil {
		return fmt.Errorf("netdp: encryption: %w", err)
	}
	defer c.Close()
	dev, err := c.Device(wgDevice)
	if err != nil {
		return fmt.Errorf("netdp: encryption: read %s: %w", wgDevice, err)
	}
	// Removals come first in the message: the kernel applies it in order.
	var peers []wgtypes.PeerConfig
	have := map[workload.NodeKey]wgtypes.Peer{}
	for _, p := range dev.Peers {
		k := workload.NodeKey(p.PublicKey)
		if _, ok := want[k]; !ok {
			peers = append(peers, wgtypes.PeerConfig{PublicKey: p.PublicKey, Remove: true})
			continue
		}
		have[k] = p
	}
	for k, w := range want {
		ep := netip.AddrPortFrom(w.node, d.wgPort)
		if p, ok := have[k]; ok && w.matches(p, ep) {
			continue
		}
		keepalive := wgKeepalive
		pc := wgtypes.PeerConfig{PublicKey: wgtypes.Key(k), Endpoint: net.UDPAddrFromAddrPort(ep), ReplaceAllowedIPs: true,
			PersistentKeepaliveInterval: &keepalive}
		for ip := range w.pods {
			pc.AllowedIPs = append(pc.AllowedIPs, net.IPNet{IP: ip.AsSlice(), Mask: net.CIDRMask(32, 32)})
		}
		peers = append(peers, pc)
	}
	if len(peers) == 0 {
		return nil
	}
	if err := c.ConfigureDevice(wgDevice, wgtypes.Config{Peers: peers}); err != nil {
		return fmt.Errorf("netdp: encryption: peers of %s: %w", wgDevice, err)
	}
	return nil
}

// matches reports whether the device's peer p is w, reached at ep.
func (w wgPeer) matches(p wgtypes.Peer, ep netip.AddrPort) bool {
	if p.Endpoint == nil || len(p.AllowedIPs) != len(w.pods) {
		return false
	}
	if got := p.Endpoint.AddrPort(); netip.AddrPortFrom(got.Addr().Unmap(), got.Port()) != ep {
		return false
	}
	for _, n := range p.AllowedIPs {
		ip, ok := netip.AddrFromSlice(n.IP)
		if ones, _ := n.Mask.Size(); !ok || ones != 32 || !w.pods[ip.Unmap()] {
			return false
		}
	}
	return true
}

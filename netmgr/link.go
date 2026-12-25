package netmgr

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"

	"github.com/vishvananda/netlink"
)

type RemoteInfo struct {
	Address    netip.Addr
	MacAddress [6]byte
}

type VIPManager struct {
	mgrLock                   sync.Mutex
	VIPDevice                 string
	vipDeviceRPFilterDisabled bool
	VIP                       netip.Prefix // IPv4
	VIPv6                     netip.Prefix
	LocalAddr                 netip.Addr
	PhyDev                    int
	dev                       string // the device LocalAddr and PhyDev are of ("": not bound)

	// device reads a device's address and index (bindDevice; a test has its own).
	device func(dev string) (netip.Addr, int, error)
	// putVIP puts a VIP on a device that lacks it (putAddr; a test has its own).
	putVIP func(dev string, vip netip.Prefix) (added bool, err error)

	ops tunnelOps // the IPIP tunnels, for the IPv4 VIP
	// sit is for the IPv6 VIP; its tunnels are only made once the node has one,
	// so a node without needs neither the sit module nor IPv6.
	sit tunnelOps
	// How the last reconcile of each kind, and Converge's last look at dev, ended.
	ipipErr, sitErr, devErr error
	vipState, vipv6State    vipState // of VIP and VIPv6
	// desired is the last remote list UpdateRemote was given, without its duplicates
	// (nil until the first call). Converge applies it again.
	desired []RemoteInfo
}

// vipState is how the last work on a VIP's address ended.
type vipState struct {
	err        error // why it is not on the VIP device
	unreplaced bool  // UpdateVIP failed: the address before it may still be there
}

func DisableRPFilter(ifName string) error {
	return os.WriteFile(fmt.Sprintf("/proc/sys/net/ipv4/conf/%s/rp_filter", ifName), []byte("0"), 0644)
}

func NewVIPManager() (*VIPManager, error) {
	return &VIPManager{VIPDevice: "lo", device: bindDevice, putVIP: putAddr, ops: netlinkOps{}, sit: sitOps{}}, nil
}

// BindToDevice makes dev's first IPv4 address the local end of the tunnels, or fails and
// changes nothing. Tunnels bound to another local address are recreated on this one by
// the next UpdateRemote or Converge.
func (m *VIPManager) BindToDevice(dev string, logger *slog.Logger) error {
	m.mgrLock.Lock()
	defer m.mgrLock.Unlock()
	addr, index, err := m.device(dev)
	if err != nil {
		return err
	}
	m.dev, m.LocalAddr, m.PhyDev, m.devErr = dev, addr, index, nil
	logger.Info("Bound VIP manager to device", "device", dev, "index", m.PhyDev, "address", m.LocalAddr)
	return nil
}

// bindDevice returns dev's first IPv4 address, which is the one l4lb sends to
// (stat.GetDestEntry), and its index, and turns its rp_filter off.
func bindDevice(dev string) (netip.Addr, int, error) {
	link, err := netlink.LinkByName(dev)
	if err != nil {
		return netip.Addr{}, 0, fmt.Errorf("failed to find device %s: %w", dev, err)
	}
	// IPv4 only: a tunnel's local end is an IPv4 address.
	addresses, err := listAddrs(link, netlink.FAMILY_V4)
	if err != nil {
		return netip.Addr{}, 0, fmt.Errorf("failed to list addresses on device %s: %w", dev, err)
	}
	for _, addr := range addresses {
		if a := addrFromIP(addr.IP); a.IsValid() {
			if err := DisableRPFilter(dev); err != nil {
				return netip.Addr{}, 0, fmt.Errorf("failed to disable rp_filter on %s: %w", dev, err)
			}
			return a, link.Attrs().Index, nil
		}
	}
	return netip.Addr{}, 0, fmt.Errorf("no IPv4 address found on device %s", dev)
}

// Converge makes the kernel match what the manager was last told, whatever changed there
// since: a VIP was taken off its device, the bound device got another address, a tunnel was
// deleted or set down, or an earlier reconcile failed for a cause that is gone. The control
// plane sends the VIPs and the fronts again only when they change or the agent reconnects.
// Other addresses on the VIP device stay, unless an UpdateVIP that failed was to replace them. To be called
// periodically; it logs what it changes, and an error only when it differs from the last one.
func (m *VIPManager) Converge(logger *slog.Logger) {
	m.mgrLock.Lock()
	defer m.mgrLock.Unlock()
	m.convergeVIP(m.VIP, &m.vipState, logger)
	m.convergeVIP(m.VIPv6, &m.vipv6State, logger)
	if m.dev == "" {
		return
	}
	devErr, ipipErr, sitErr := m.devErr, m.ipipErr, m.sitErr
	addr, index, err := m.device(m.dev)
	m.devErr = err
	logOutcome(logger, "the bound device", devErr, err)
	// Without an address (it may be about to get the next one) the tunnels stay.
	if err == nil {
		if addr != m.LocalAddr {
			logger.Info("The bound device has another address", "device", m.dev, "was", m.LocalAddr, "address", addr)
		}
		m.LocalAddr, m.PhyDev = addr, index
	}
	if m.desired == nil {
		return
	}
	logOutcome(logger, "the IPIP tunnels", ipipErr, m.reconcileIPIP(logger))
	logOutcome(logger, "the tunnels of the IPv6 VIP", sitErr, m.reconcileSit(logger))
}

// convergeVIP puts vip, if there is one, back on the VIP device, or finishes the UpdateVIP
// that failed.
func (m *VIPManager) convergeVIP(vip netip.Prefix, s *vipState, logger *slog.Logger) {
	if !vip.IsValid() {
		return
	}
	last := s.err
	if s.unreplaced {
		_ = m.setVIP(vip, s, logger) // in s.err
	} else {
		var added bool
		if added, s.err = m.putVIP(m.VIPDevice, vip); added {
			logger.Warn("The VIP was not on its device; put back", "vip", vip, "dev", m.VIPDevice)
		}
	}
	logOutcome(logger, "the VIP "+vip.Addr().String(), last, s.err)
}

// setVIP is replaceVIP with its outcome kept in s.
func (m *VIPManager) setVIP(vip netip.Prefix, s *vipState, logger *slog.Logger) error {
	err := m.replaceVIP(vip, logger)
	*s = vipState{err: err, unreplaced: err != nil}
	return err
}

// logOutcome logs err unless the last outcome was the same, and the end of an error.
func logOutcome(logger *slog.Logger, what string, last, err error) {
	switch {
	case err != nil && (last == nil || last.Error() != err.Error()):
		logger.Error("Failed to converge; will retry", "what", what, "error", err)
	case err == nil && last != nil:
		logger.Info("Converged after a failure", "what", what)
	}
}

// reconcile converges the IPIP tunnels on the desired fronts and returns their
// error. It does the same for the sit tunnels, whose failure is only logged: what the
// IPv4 VIP needs is then in place. Either failure takes the VIP of its family out of
// AppliedVIPs until Converge has repaired it.
func (m *VIPManager) reconcile(logger *slog.Logger) error {
	err := m.reconcileIPIP(logger)
	if serr := m.reconcileSit(logger); serr != nil {
		logger.Error("Failed to reconcile the tunnels of the IPv6 VIP", "error", serr)
	}
	return err
}

func (m *VIPManager) reconcileIPIP(logger *slog.Logger) error {
	m.ipipErr = reconcileTunnels(m.ops, m.desired, m.LocalAddr, m.PhyDev, logger.With("kind", "ipip"))
	return m.ipipErr
}

// reconcileSit converges the sit tunnels on the desired fronts. While the node has
// no IPv6 VIP it creates none, but keeps those a previous run left to current fronts
// (a restarted agent may be told of the VIP after the fronts) and deletes the others.
func (m *VIPManager) reconcileSit(logger *slog.Logger) error {
	desired := m.desired
	if !m.VIPv6.IsValid() {
		have, err := m.sit.list()
		if err != nil {
			m.sitErr = fmt.Errorf("list tunnel links: %w", err)
			return m.sitErr
		}
		desired = nil
		for _, r := range m.desired {
			if slices.ContainsFunc(have, func(t tunnel) bool { return t.Name == tunnelName(r.MacAddress) }) {
				desired = append(desired, r)
			}
		}
	}
	m.sitErr = reconcileTunnels(m.sit, desired, m.LocalAddr, m.PhyDev, logger.With("kind", "sit"))
	return m.sitErr
}

// AppliedVIPs returns the VIPs the node takes packets for: those that are on the VIP
// device (as of the last UpdateVIP or Converge), each only if the last reconcile of its family's tunnels succeeded, and none
// while the bound device is gone or has no address.
func (m *VIPManager) AppliedVIPs() []netip.Addr {
	m.mgrLock.Lock()
	defer m.mgrLock.Unlock()
	if m.devErr != nil {
		return nil
	}
	var out []netip.Addr
	if m.VIP.IsValid() && m.vipState.err == nil && m.ipipErr == nil {
		out = append(out, m.VIP.Addr())
	}
	if m.VIPv6.IsValid() && m.vipv6State.err == nil && m.sitErr == nil {
		out = append(out, m.VIPv6.Addr())
	}
	return out
}

// UpdateRemote makes the kernel hold exactly one IPIP decap tunnel per front in
// remotes (and one sit tunnel, when the node has an IPv6 VIP) among the tunnels
// this package owns (see TunnelGroup): it reads the tunnels from the kernel, so
// tunnels a previous run of the agent left for fronts no longer listed are
// deleted, and a tunnel that already matches is kept (same ifindex, no decap
// gap). Links it does not own are never touched. Of two fronts with one MAC or address
// only one gets a tunnel (uniqueFronts). What fails is returned, and tried again
// by Converge. The manager must be bound (BindToDevice) first.
func (m *VIPManager) UpdateRemote(remotes []RemoteInfo, logger *slog.Logger) error {
	m.mgrLock.Lock()
	defer m.mgrLock.Unlock()
	if !m.LocalAddr.IsValid() {
		return errors.New("VIP manager is not bound to a device")
	}
	var dropped []RemoteInfo
	m.desired, dropped = uniqueFronts(remotes)
	for _, r := range dropped {
		logger.Warn("Duplicate front in remote list, skipped", "address", r.Address, "mac", net.HardwareAddr(r.MacAddress[:]).String())
	}
	return m.reconcile(logger)
}

// UpdateVIP puts vip on the VIP device in place of the other addresses of its
// family there: a node has one IPv4 and one IPv6 VIP, and setting one leaves the
// other. The first IPv6 VIP also makes the tunnels its packets arrive by, if the
// fronts are known already. What fails is returned, and tried again by Converge: from
// here on that is about vip, not the one before it.
//
// It also turns TCP MTU probing on, for the connections to the VIP (the setting is the
// whole node's). Without that they work but for a path that loses the ICMP errors, so a
// failure is only logged.
func (m *VIPManager) UpdateVIP(vip netip.Prefix, logger *slog.Logger) error {
	m.mgrLock.Lock()
	defer m.mgrLock.Unlock()
	if err := EnableTCPMTUProbing(); err != nil {
		logger.Warn("A connection to the VIP stalls if its path MTU errors are lost", "error", err)
	}
	if vip.Addr().Is4() {
		m.VIP = vip
		return m.setVIP(vip, &m.vipState, logger)
	}
	m.VIPv6 = vip
	if err := m.setVIP(vip, &m.vipv6State, logger); err != nil {
		return err
	}
	if m.LocalAddr.IsValid() && m.desired != nil {
		if err := m.reconcileSit(logger); err != nil {
			return fmt.Errorf("tunnels of the IPv6 VIP: %w", err)
		}
	}
	return nil
}

// replaceVIP is UpdateVIP's work on the VIP device.
func (m *VIPManager) replaceVIP(vip netip.Prefix, logger *slog.Logger) error {
	if !m.vipDeviceRPFilterDisabled {
		if err := DisableRPFilter(m.VIPDevice); err != nil {
			return fmt.Errorf("failed to disable rp_filter on %s: %w", m.VIPDevice, err)
		}
		m.vipDeviceRPFilterDisabled = true
	}
	link, err := netlink.LinkByName(m.VIPDevice)
	if err != nil {
		return err
	}
	family := netlink.FAMILY_V4
	if vip.Addr().Is6() {
		family = netlink.FAMILY_V6
	}
	addrs, err := listAddrs(link, family)
	if err != nil {
		return err
	}
	for _, addr := range addrs {
		curAddr, ok := netip.AddrFromSlice(addr.IP)
		if !ok || vip.Addr() == curAddr || curAddr.IsLoopback() {
			continue
		}
		if err := netlink.AddrDel(link, &netlink.Addr{IPNet: &net.IPNet{
			IP:   curAddr.AsSlice(),
			Mask: net.CIDRMask(curAddr.BitLen(), curAddr.BitLen()),
		}}); err != nil {
			logger.Error("Failed to remove addr", "addr", addr, "dev", m.VIPDevice, "error", err)
		}
	}
	added, err := m.putVIP(m.VIPDevice, vip)
	if added {
		logger.Info("VIP updated", "vip", vip, "dev", m.VIPDevice)
	}
	return err
}

// putAddr puts vip on dev unless dev has its address already.
func putAddr(dev string, vip netip.Prefix) (added bool, err error) {
	link, err := netlink.LinkByName(dev)
	if err != nil {
		return false, fmt.Errorf("failed to find device %s: %w", dev, err)
	}
	family := netlink.FAMILY_V4
	if vip.Addr().Is6() {
		family = netlink.FAMILY_V6
	}
	addrs, err := listAddrs(link, family)
	if err != nil {
		return false, fmt.Errorf("failed to list addresses on device %s: %w", dev, err)
	}
	if slices.ContainsFunc(addrs, func(a netlink.Addr) bool {
		cur, ok := netip.AddrFromSlice(a.IP)
		return ok && cur == vip.Addr()
	}) {
		return false, nil
	}
	if err := netlink.AddrAdd(link, &netlink.Addr{IPNet: &net.IPNet{
		IP:   vip.Addr().AsSlice(),
		Mask: net.CIDRMask(vip.Bits(), vip.Addr().BitLen()),
	}}); err != nil {
		return false, fmt.Errorf("failed to add VIP %s to device %s: %w", vip, dev, err)
	}
	return true, nil
}

// RemoveVIP takes vip off the VIP device, whether this manager or a previous run of the
// agent put it there; one that is not there is no error. Without an IPv6 VIP left, the
// tunnels its packets arrive by go too. The IPIP tunnels follow the fronts alone.
func (m *VIPManager) RemoveVIP(vip netip.Addr, logger *slog.Logger) error {
	m.mgrLock.Lock()
	defer m.mgrLock.Unlock()
	if !vip.IsValid() {
		return errors.New("invalid VIP")
	}
	if vip.IsLoopback() {
		return nil // was there before it was declared a VIP, and is needed
	}
	link, err := netlink.LinkByName(m.VIPDevice)
	if err != nil {
		return err
	}
	family := netlink.FAMILY_V4
	if vip.Is6() {
		family = netlink.FAMILY_V6
	}
	addrs, err := listAddrs(link, family)
	if err != nil {
		return err
	}
	other := false // another address that can be a VIP this manager was not told of yet
	for _, addr := range addrs {
		if a, ok := netip.AddrFromSlice(addr.IP); !ok || a != vip {
			other = other || ok && !a.IsLoopback() && !a.IsLinkLocalUnicast()
			continue
		}
		if err := netlink.AddrDel(link, &netlink.Addr{IPNet: addr.IPNet}); err != nil {
			return fmt.Errorf("failed to remove VIP %s from device %s: %w", vip, m.VIPDevice, err)
		}
		logger.Info("VIP removed", "vip", vip, "dev", m.VIPDevice)
	}
	if m.VIP.Addr() == vip {
		m.VIP, m.vipState = netip.Prefix{}, vipState{}
	}
	if m.VIPv6.Addr() == vip {
		m.VIPv6, m.vipv6State, other = netip.Prefix{}, vipState{}, false
	}
	if vip.Is6() && !m.VIPv6.IsValid() && !other {
		if err := reconcileTunnels(m.sit, nil, m.LocalAddr, m.PhyDev, logger.With("kind", "sit")); err != nil {
			return fmt.Errorf("tunnels of the IPv6 VIP: %w", err)
		}
		m.sitErr = nil
	}
	return nil
}

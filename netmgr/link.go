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

	ops tunnelOps // the IPIP tunnels, for the IPv4 VIP
	// sit is for the IPv6 VIP; its tunnels are only made once the node has one,
	// so a node without needs neither the sit module nor IPv6.
	sit       tunnelOps
	sitFailed bool // the last reconcile of the sit tunnels failed
	// desired is the last remote list UpdateRemote was given (nil until the
	// first call), re-applied when BindToDevice changes the local address.
	desired []RemoteInfo
}

func DisableRPFilter(ifName string) error {
	return os.WriteFile(fmt.Sprintf("/proc/sys/net/ipv4/conf/%s/rp_filter", ifName), []byte("0"), 0644)
}

func NewVIPManager() (*VIPManager, error) {
	return &VIPManager{VIPDevice: "lo", ops: netlinkOps{}, sit: sitOps{}}, nil
}

// BindToDevice makes dev's first IPv4 address the local end of the tunnels.
// If UpdateRemote has been called, the tunnels are reconciled at once: those
// bound to another local address are recreated on the new one.
func (m *VIPManager) BindToDevice(dev string, logger *slog.Logger) error {
	m.mgrLock.Lock()
	defer m.mgrLock.Unlock()
	link, err := netlink.LinkByName(dev)
	if err != nil {
		return fmt.Errorf("failed to find device %s: %w", dev, err)
	}
	// IPv4 only: a tunnel's local end is an IPv4 address.
	addresses, err := netlink.AddrList(link, netlink.FAMILY_V4)
	if err != nil {
		return fmt.Errorf("failed to list addresses on device %s: %w", dev, err)
	}
	var boundAddr netip.Addr
	for _, addr := range addresses {
		if a := addrFromIP(addr.IP); a.IsValid() {
			boundAddr = a
			break
		}
	}
	if !boundAddr.IsValid() {
		return fmt.Errorf("no IPv4 address found on device %s", dev)
	}
	if err := DisableRPFilter(dev); err != nil {
		return fmt.Errorf("failed to disable rp_filter on %s: %w", dev, err)
	}
	m.LocalAddr = boundAddr
	m.PhyDev = link.Attrs().Index
	logger.Info("Bound VIP manager to device", "device", dev, "index", m.PhyDev, "address", m.LocalAddr)
	if m.desired != nil {
		if err := m.reconcile(logger); err != nil {
			return fmt.Errorf("failed to reconcile tunnels on %s: %w", dev, err)
		}
	}
	return nil
}

// reconcile converges the IPIP tunnels on the desired fronts and returns their
// error. It does the same for the sit tunnels, whose failure is only logged and
// takes the IPv6 VIP out of AppliedVIPs: what the IPv4 VIP needs is then in place,
// and must be recorded as such.
func (m *VIPManager) reconcile(logger *slog.Logger) error {
	err := reconcileTunnels(m.ops, m.desired, m.LocalAddr, m.PhyDev, logger.With("kind", "ipip"))
	if serr := m.reconcileSit(logger); serr != nil {
		logger.Error("Failed to reconcile the tunnels of the IPv6 VIP", "error", serr)
	}
	return err
}

// reconcileSit converges the sit tunnels on the desired fronts. While the node has
// no IPv6 VIP it creates none, but keeps those a previous run left to current fronts
// (a restarted agent may be told of the VIP after the fronts) and deletes the others.
func (m *VIPManager) reconcileSit(logger *slog.Logger) error {
	desired := m.desired
	if !m.VIPv6.IsValid() {
		have, err := m.sit.list()
		if err != nil {
			return fmt.Errorf("list tunnel links: %w", err)
		}
		desired = nil
		for _, r := range m.desired {
			if slices.ContainsFunc(have, func(t tunnel) bool { return t.Name == tunnelName(r.MacAddress) }) {
				desired = append(desired, r)
			}
		}
	}
	err := reconcileTunnels(m.sit, desired, m.LocalAddr, m.PhyDev, logger.With("kind", "sit"))
	m.sitFailed = err != nil
	return err
}

// RetrySit reconciles the tunnels of the IPv6 VIP again if that failed the last time, for
// a cause that may have gone, as a missing sit module. The control plane sends the fronts
// again only when they change or the agent reconnects.
func (m *VIPManager) RetrySit(logger *slog.Logger) {
	m.mgrLock.Lock()
	defer m.mgrLock.Unlock()
	if !m.sitFailed || !m.LocalAddr.IsValid() || m.desired == nil {
		return
	}
	if err := m.reconcileSit(logger); err != nil {
		logger.Warn("The tunnels of the IPv6 VIP still fail", "error", err)
		return
	}
	logger.Info("The tunnels of the IPv6 VIP are in place after a retry")
}

// AppliedVIPs returns the VIPs the node takes packets for: those put on the VIP
// device, the IPv6 one only if the last reconcile of its tunnels succeeded.
func (m *VIPManager) AppliedVIPs() []netip.Addr {
	m.mgrLock.Lock()
	defer m.mgrLock.Unlock()
	var out []netip.Addr
	if m.VIP.IsValid() {
		out = append(out, m.VIP.Addr())
	}
	if m.VIPv6.IsValid() && !m.sitFailed {
		out = append(out, m.VIPv6.Addr())
	}
	return out
}

// UpdateRemote makes the kernel hold exactly one IPIP decap tunnel per front in
// remotes (and one sit tunnel, when the node has an IPv6 VIP) among the tunnels
// this package owns (see TunnelGroup): it reads the tunnels from the kernel, so
// tunnels a previous run of the agent left for fronts no longer listed are
// deleted, and a tunnel that already matches is kept (same ifindex, no decap
// gap). Links it does not own are never touched.
// The manager must be bound (BindToDevice) first.
func (m *VIPManager) UpdateRemote(remotes []RemoteInfo, logger *slog.Logger) error {
	m.mgrLock.Lock()
	defer m.mgrLock.Unlock()
	if !m.LocalAddr.IsValid() {
		return errors.New("VIP manager is not bound to a device")
	}
	m.desired = append([]RemoteInfo{}, remotes...)
	return m.reconcile(logger)
}

// UpdateVIP puts vip on the VIP device in place of the other addresses of its
// family there: a node has one IPv4 and one IPv6 VIP, and setting one leaves the
// other. The first IPv6 VIP also makes the tunnels its packets arrive by, if the
// fronts are known already.
func (m *VIPManager) UpdateVIP(vip netip.Prefix, logger *slog.Logger) error {
	m.mgrLock.Lock()
	defer m.mgrLock.Unlock()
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
	addrs, err := netlink.AddrList(link, family)
	if err != nil {
		return err
	}
	var alreadySet bool
	for _, addr := range addrs {
		curAddr, ok := netip.AddrFromSlice(addr.IP)
		if !ok {
			continue
		}
		if vip.Addr() == curAddr {
			alreadySet = true
			continue
		}
		if curAddr.IsLoopback() {
			continue
		}
		if err := netlink.AddrDel(link, &netlink.Addr{IPNet: &net.IPNet{
			IP:   curAddr.AsSlice(),
			Mask: net.CIDRMask(curAddr.BitLen(), curAddr.BitLen()),
		}}); err != nil {
			logger.Error("Failed to remove addr", "addr", addr, "dev", m.VIPDevice, "error", err)
		}
	}
	if !alreadySet {
		if err := netlink.AddrAdd(link, &netlink.Addr{IPNet: &net.IPNet{
			IP:   vip.Addr().AsSlice(),
			Mask: net.CIDRMask(vip.Bits(), vip.Addr().BitLen()),
		}}); err != nil {
			return fmt.Errorf("failed to add VIP %s to device %s: %w", vip, m.VIPDevice, err)
		}
		logger.Info("VIP updated", "vip", vip, "dev", m.VIPDevice)
	}
	if vip.Addr().Is4() {
		m.VIP = vip
		return nil
	}
	m.VIPv6 = vip
	if m.LocalAddr.IsValid() && m.desired != nil {
		if err := m.reconcileSit(logger); err != nil {
			return fmt.Errorf("tunnels of the IPv6 VIP: %w", err)
		}
	}
	return nil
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
	addrs, err := netlink.AddrList(link, family)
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
		m.VIP = netip.Prefix{}
	}
	if m.VIPv6.Addr() == vip {
		m.VIPv6, other = netip.Prefix{}, false
	}
	if vip.Is6() && !m.VIPv6.IsValid() && !other {
		if err := reconcileTunnels(m.sit, nil, m.LocalAddr, m.PhyDev, logger.With("kind", "sit")); err != nil {
			return fmt.Errorf("tunnels of the IPv6 VIP: %w", err)
		}
		m.sitFailed = false
	}
	return nil
}

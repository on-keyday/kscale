package netmgr

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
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
	VIP                       netip.Prefix
	LocalAddr                 netip.Addr
	PhyDev                    int

	ops tunnelOps
	// desired is the last remote list UpdateRemote was given (nil until the
	// first call), re-applied when BindToDevice changes the local address.
	desired []RemoteInfo
}

func DisableRPFilter(ifName string) error {
	return os.WriteFile(fmt.Sprintf("/proc/sys/net/ipv4/conf/%s/rp_filter", ifName), []byte("0"), 0644)
}

func NewVIPManager() (*VIPManager, error) {
	return &VIPManager{VIPDevice: "lo", ops: netlinkOps{}}, nil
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
	// IPv4 only: an IPIP tunnel's local end is an IPv4 address.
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
		if err := reconcileTunnels(m.ops, m.desired, m.LocalAddr, m.PhyDev, logger); err != nil {
			return fmt.Errorf("failed to reconcile tunnels on %s: %w", dev, err)
		}
	}
	return nil
}

// UpdateRemote makes the kernel hold exactly one IPIP decap tunnel per front
// in remotes among the tunnels this package owns (see TunnelGroup): it reads
// the tunnels from the kernel, so tunnels a previous run of the agent left for
// fronts no longer listed are deleted, and a tunnel that already matches is
// kept (same ifindex, no decap gap). Links it does not own are never touched.
// The manager must be bound (BindToDevice) first.
func (m *VIPManager) UpdateRemote(remotes []RemoteInfo, logger *slog.Logger) error {
	m.mgrLock.Lock()
	defer m.mgrLock.Unlock()
	if !m.LocalAddr.IsValid() {
		return errors.New("VIP manager is not bound to a device")
	}
	m.desired = append([]RemoteInfo{}, remotes...)
	return reconcileTunnels(m.ops, m.desired, m.LocalAddr, m.PhyDev, logger)
}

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
	addrs, err := netlink.AddrList(link, netlink.FAMILY_ALL)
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
	if alreadySet {
		return nil
	}
	if err := netlink.AddrAdd(link, &netlink.Addr{IPNet: &net.IPNet{
		IP:   vip.Addr().AsSlice(),
		Mask: net.CIDRMask(vip.Bits(), vip.Addr().BitLen()),
	}}); err != nil {
		return fmt.Errorf("failed to add VIP %s to device %s: %w", vip, m.VIPDevice, err)
	}

	m.VIP = vip
	logger.Info("VIP updated", "vip", vip, "dev", m.VIPDevice)
	return nil
}

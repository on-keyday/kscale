// Package podnet holds what the kscale CNI plugin (cmd/kscale-cni, root, run
// once per sandbox) and the workload eBPF datapath (in workloadagent, non-root)
// must agree on without talking to each other: the naming rules that turn a
// sandbox ID into the host-side veth name and the pod's MAC, the fixed gateway
// address, and the node-local IPAM. Because both sides derive the same names
// from the sandbox ID (which the agent reads back from CRI), the plugin never
// needs a channel to the agent.
// See notes/ai/2026_09_25_workload_pod_netns_ebpf_design.md.
package podnet

import (
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
)

// GatewayIP is the pod's default gateway. It is never assigned to any interface:
// the plugin installs a permanent neighbor entry for it pointing at the host-side
// veth's MAC, so every packet the pod sends leaves through that veth (where the
// datapath's egress program sees it) without ARP.
var GatewayIP = netip.MustParseAddr("169.254.1.1")

// GatewayIP6 is GatewayIP for the pod's IPv6 packets.
var GatewayIP6 = netip.MustParseAddr("fe80::1")

// podPrefix6 is where the pods' IPv6 addresses are: a unique local prefix (RFC
// 4193, its global ID drawn at random), the same on every node.
var podPrefix6 = netip.MustParsePrefix("fd29:f031:e77e::/96")

// PodIPv6 is the IPv6 address of the pod whose IPv4 address is ip: podPrefix6
// followed by ip, so it needs no lease of its own. It is seen only between the
// pod and the datapath, which puts the IPv6 VIP in its place in what leaves the
// node.
func PodIPv6(ip netip.Addr) netip.Addr {
	b, v4 := podPrefix6.Addr().As16(), ip.As4()
	copy(b[12:], v4[:])
	return netip.AddrFrom16(b)
}

// idPrefixLen is how many hex chars of the sandbox ID the names use: "ksc" + 12
// = 15 chars, the Linux interface-name limit (IFNAMSIZ-1).
const idPrefixLen = 12

func idPrefix(sandboxID string) (string, error) {
	if len(sandboxID) < idPrefixLen {
		return "", fmt.Errorf("sandbox id %q: shorter than %d chars", sandboxID, idPrefixLen)
	}
	// Lowercase only: every name made from it must pass IsHostVethName, or the
	// node-wide sweeps (EnsureGuards, WiredSandboxes) would not see the veth
	// and would treat a live pod as gone.
	p := sandboxID[:idPrefixLen]
	if !IsHostVethName(HostVethPrefix + p) {
		return "", fmt.Errorf("sandbox id %q: not lowercase hex", sandboxID)
	}
	return p, nil
}

// HostVethName is the host-side end of the pod's veth pair.
func HostVethName(sandboxID string) (string, error) {
	p, err := idPrefix(sandboxID)
	if err != nil {
		return "", err
	}
	return HostVethPrefix + p, nil
}

// HostVethPrefix starts every host-side veth name the CNI creates.
const HostVethPrefix = "ksc"

// IsHostVethName reports whether name has the shape HostVethName produces
// ("ksc" + 12 lowercase hex).
func IsHostVethName(name string) bool {
	if len(name) != len(HostVethPrefix)+12 || name[:len(HostVethPrefix)] != HostVethPrefix {
		return false
	}
	for _, c := range name[len(HostVethPrefix):] {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// PodMAC is the pod-side interface's MAC: 02 (locally administered, unicast)
// followed by the first 5 bytes of the sandbox ID.
func PodMAC(sandboxID string) (net.HardwareAddr, error) {
	return idMAC(0x02, sandboxID)
}

// HostMAC is the host-side veth's MAC: 06 (locally administered, unicast) then
// the same 5 bytes. The veth is created with it rather than with a kernel-random
// MAC, because systemd-udev's MACAddressPolicy=persistent rewrites random ones
// after creation, which leaves the pod's permanent gateway neighbor pointing at
// a MAC the node no longer accepts.
func HostMAC(sandboxID string) (net.HardwareAddr, error) {
	return idMAC(0x06, sandboxID)
}

func idMAC(first byte, sandboxID string) (net.HardwareAddr, error) {
	p, err := idPrefix(sandboxID)
	if err != nil {
		return nil, err
	}
	b, _ := hex.DecodeString(p[:10])
	return append(net.HardwareAddr{first}, b...), nil
}

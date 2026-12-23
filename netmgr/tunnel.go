package netmgr

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// TunnelGroup is the link group (IFLA_GROUP) the decap tunnels this
// package creates are put in: the mark that says "netagent owns this link".
// The tunnels outlive the agent, so a restarted agent finds its own ones in
// the kernel by this mark (and the name form, see owned) and reconciles them
// against the desired fronts; links without the mark are never touched. 107
// is also the rtproto kscale tags its host routes with (workload/localport).
// The group is set in the RTM_NEWLINK that creates the tunnel, so no tunnel
// exists unmarked even if the agent dies mid-create.
const TunnelGroup uint32 = 107

// tunnel is an IPIP (or, from sitOps, a sit) link as read from the kernel.
type tunnel struct {
	Name   string
	Index  int
	Local  netip.Addr // invalid when the tunnel has no fixed local address
	Remote netip.Addr
	Group  uint32
}

// tunnelName is the name of the tunnel to the front with this MAC: the MAC in
// hex, 12 characters.
func tunnelName(mac [6]byte) string { return hex.EncodeToString(mac[:]) }

func isTunnelName(name string) bool {
	if len(name) != 12 {
		return false
	}
	for _, c := range name {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// owned reports whether t is a tunnel this package manages: an IPIP link with
// a tunnelName-form name in TunnelGroup. Tunnels created before the mark
// existed (same name form, default group 0) are adopted when they carry our
// bound local address, or when their name is a desired front's (the code
// before the mark deleted and recreated whatever link held that name, so this
// takes no more than it did). Anything else (tunl0, an operator's tunnel, a
// tunnel in another group) is not ours and is left alone.
func owned(t tunnel, local netip.Addr, desiredName bool) bool {
	if !isTunnelName(t.Name) {
		return false
	}
	if t.Group == TunnelGroup {
		return true
	}
	return t.Group == 0 && (desiredName || (local.IsValid() && t.Local == local))
}

// tunnelPlan is what reconcile does, in order: delete Del, refresh Keep (mark
// the adopted ones, set up, rp_filter), create Add.
type tunnelPlan struct {
	Del  []tunnel
	Keep []tunnel
	Add  []RemoteInfo
	// Dropped are desired entries that repeat another entry's name (MAC) or
	// remote address; the kernel holds one IPIP tunnel per (local, remote),
	// so only one is applied.
	Dropped []RemoteInfo
}

// planTunnels diffs the kernel's IPIP links (actual) against the desired
// fronts for a manager bound to local. Only owned links are deleted or kept.
// Where two desired entries share a MAC or an address, the one with the
// lowest (address, MAC) is applied.
// An owned tunnel is kept as is when its name, local and remote all match a
// desired front; one whose local or remote differ (local address changed, or
// the front's address changed under the same MAC) is deleted and recreated,
// and one whose name is not desired (front gone, or the same address now
// under a different MAC) is deleted. Deletions run before creations so a new
// tunnel can take a (local, remote) pair a deleted one held: the kernel
// refuses a second IPIP tunnel with the same pair regardless of name.
func planTunnels(actual []tunnel, desired []RemoteInfo, local netip.Addr) tunnelPlan {
	var p tunnelPlan
	// Sorted so which of two entries sharing an address wins does not depend
	// on the push's order (else alternating pushes would flap the tunnel).
	sorted := append([]RemoteInfo(nil), desired...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if c := sorted[i].Address.Unmap().Compare(sorted[j].Address.Unmap()); c != 0 {
			return c < 0
		}
		return bytes.Compare(sorted[i].MacAddress[:], sorted[j].MacAddress[:]) < 0
	})
	want := make(map[string]RemoteInfo, len(desired))
	seenAddr := make(map[netip.Addr]bool, len(desired))
	var order []string
	for _, r := range sorted {
		name := tunnelName(r.MacAddress)
		addr := r.Address.Unmap()
		if _, dup := want[name]; dup || seenAddr[addr] {
			p.Dropped = append(p.Dropped, r)
			continue
		}
		r.Address = addr
		want[name] = r
		seenAddr[addr] = true
		order = append(order, name)
	}
	kept := make(map[string]bool, len(desired))
	for _, t := range actual {
		r, ok := want[t.Name]
		if !owned(t, local, ok) {
			continue
		}
		if ok && !kept[t.Name] && t.Local == local && t.Remote == r.Address {
			p.Keep = append(p.Keep, t)
			kept[t.Name] = true
			continue
		}
		p.Del = append(p.Del, t)
	}
	for _, name := range order {
		if !kept[name] {
			p.Add = append(p.Add, want[name])
		}
	}
	return p
}

// tunnelOps is the kernel side of reconcileTunnels for one kind of link;
// netlinkOps (IPIP) and sitOps in production, a fake in the unit tests.
type tunnelOps interface {
	// list returns every link of the kind (IPIP: non-flow-based) in the network
	// namespace.
	list() ([]tunnel, error)
	add(name string, local, remote netip.Addr, parent int) error
	del(t tunnel) error
	setGroup(t tunnel) error
	setUp(name string) error
	sysctls(name string) error // the device settings its decap needs
}

// reconcileTunnels converges the kernel's owned tunnels of one kind on desired. It is
// level-triggered: it reads the kernel's tunnels every time rather than
// trusting what an earlier call (or an earlier process) did, and keeps a
// tunnel that already matches without touching its ifindex, so a front's
// decap is not interrupted by a restart or a repeated push. If the kernel's
// links cannot be listed it changes nothing and returns the error. Past that,
// it applies every step it can and returns the joined errors; the next call
// retries what failed.
func reconcileTunnels(ops tunnelOps, desired []RemoteInfo, local netip.Addr, parent int, logger *slog.Logger) error {
	actual, err := ops.list()
	if err != nil {
		return fmt.Errorf("list tunnel links: %w", err)
	}
	p := planTunnels(actual, desired, local)
	for _, r := range p.Dropped {
		logger.Warn("Duplicate front in remote list, skipped", "address", r.Address, "mac", net.HardwareAddr(r.MacAddress[:]).String())
	}
	var errs []error
	for _, t := range p.Del {
		if err := ops.del(t); err != nil {
			errs = append(errs, fmt.Errorf("delete iptun %s: %w", t.Name, err))
			continue
		}
		logger.Info("Deleted iptun link", "link", t.Name, "remote", t.Remote, "local", t.Local)
	}
	for _, t := range p.Keep {
		if t.Group != TunnelGroup {
			if err := ops.setGroup(t); err != nil {
				errs = append(errs, fmt.Errorf("mark iptun %s: %w", t.Name, err))
				continue
			}
			logger.Info("Adopted iptun link", "link", t.Name, "remote", t.Remote)
		}
		// Re-asserted each time: someone may have set the link down or a
		// sysctl back since.
		if err := ops.setUp(t.Name); err != nil {
			errs = append(errs, fmt.Errorf("set up iptun %s: %w", t.Name, err))
			continue
		}
		if err := ops.sysctls(t.Name); err != nil {
			errs = append(errs, fmt.Errorf("sysctls of %s: %w", t.Name, err))
		}
	}
	for _, r := range p.Add {
		name := tunnelName(r.MacAddress)
		if err := ops.add(name, local, r.Address, parent); err != nil {
			// EEXIST here means a link we do not own holds the name or the
			// (local, remote) pair; it is left for the operator.
			errs = append(errs, fmt.Errorf("add iptun %s: %w", name, err))
			continue
		}
		if err := ops.setUp(name); err != nil {
			errs = append(errs, fmt.Errorf("set up iptun %s: %w", name, err))
			continue
		}
		time.Sleep(100 * time.Millisecond) // Give some time for the link to be up
		if err := ops.sysctls(name); err != nil {
			errs = append(errs, fmt.Errorf("sysctls of %s: %w", name, err))
			continue
		}
		logger.Info("Created iptun link", "link", name, "remote", r.Address, "local", local)
	}
	logger.Info("Reconciled iptun links", "kept", len(p.Keep), "added", len(p.Add), "deleted", len(p.Del), "errors", len(errs))
	return errors.Join(errs...)
}

// netlinkOps is tunnelOps over the current network namespace.
type netlinkOps struct{}

func addrFromIP(ip net.IP) netip.Addr {
	if v4 := ip.To4(); v4 != nil {
		a, _ := netip.AddrFromSlice(v4)
		return a
	}
	return netip.Addr{}
}

func (netlinkOps) list() ([]tunnel, error) {
	links, err := netlink.LinkList()
	if err != nil {
		return nil, err
	}
	var out []tunnel
	for _, l := range links {
		t, ok := l.(*netlink.Iptun)
		if !ok || t.FlowBased {
			continue
		}
		out = append(out, tunnel{
			Name:   t.Name,
			Index:  t.Index,
			Local:  addrFromIP(t.Local),
			Remote: addrFromIP(t.Remote),
			Group:  t.Group,
		})
	}
	return out, nil
}

// add creates the tunnel already marked. ParentIndex goes out as IFLA_LINK,
// which ipip ignores (its underlay link is IFLA_IPTUN_LINK): the tunnel reads
// back with link 0, so planTunnels does not compare it.
func (netlinkOps) add(name string, local, remote netip.Addr, parent int) error {
	return netlink.LinkAdd(&netlink.Iptun{
		LinkAttrs: netlink.LinkAttrs{
			Name:        name,
			ParentIndex: parent,
			Group:       TunnelGroup,
		},
		Local:  local.AsSlice(),
		Remote: remote.AsSlice(),
	})
}

func (netlinkOps) del(t tunnel) error {
	err := netlink.LinkDel(&netlink.Iptun{LinkAttrs: netlink.LinkAttrs{Index: t.Index, Name: t.Name}})
	if errors.Is(err, syscall.ENODEV) {
		return nil // already gone
	}
	return err
}

func (netlinkOps) setGroup(t tunnel) error {
	return netlink.LinkSetGroup(&netlink.Iptun{LinkAttrs: netlink.LinkAttrs{Index: t.Index, Name: t.Name}}, int(TunnelGroup))
}

func (netlinkOps) setUp(name string) error {
	l, err := netlink.LinkByName(name)
	if err != nil {
		return err
	}
	return netlink.LinkSetUp(l)
}

func (netlinkOps) sysctls(name string) error { return DisableRPFilter(name) }

// sitOps is tunnelOps over the IPv6-in-IPv4 (sit) links of the current network
// namespace: l4lb sends the packets of the IPv6 VIP as protocol 41, which an IPIP
// link does not take. The links are named sitPrefix + tunnelName, so that a front can
// have one of each kind; list and the others speak of them without the prefix.
//
// The kernel offers a protocol 4 packet to the IPIP links first, and to the sit links
// only when none matches: a sit link beside a front's IPIP link leaves IPv4 alone.
type sitOps struct{ netlinkOps }

const sitPrefix = "6"

func (sitOps) list() ([]tunnel, error) {
	links, err := netlink.LinkList()
	if err != nil {
		return nil, err
	}
	var out []tunnel
	for _, l := range links {
		t, ok := l.(*netlink.Sittun)
		if !ok {
			continue
		}
		name, ok := strings.CutPrefix(t.Name, sitPrefix)
		if !ok {
			continue
		}
		out = append(out, tunnel{
			Name:   name,
			Index:  t.Index,
			Local:  addrFromIP(t.Local),
			Remote: addrFromIP(t.Remote),
			Group:  t.Group,
		})
	}
	return out, nil
}

func (o sitOps) add(name string, local, remote netip.Addr, _ int) error {
	if err := netlink.LinkAdd(&netlink.Sittun{
		LinkAttrs: netlink.LinkAttrs{Name: sitPrefix + name, Group: TunnelGroup},
		Local:     local.AsSlice(),
		Remote:    remote.AsSlice(),
		Proto:     unix.IPPROTO_IPV6,
	}); err != nil {
		return err
	}
	return o.sysctls(name) // before the link is up
}

func (o sitOps) setUp(name string) error { return o.netlinkOps.setUp(sitPrefix + name) }

// sysctls turns router advertisements off (the link only receives, and must neither
// solicit routers nor take routes from what arrives on it) and IPv6 on, whatever the
// default for new links is: without it the link drops what it decapsulates. IPv6 has
// no rp_filter.
func (sitOps) sysctls(name string) error {
	conf := "/proc/sys/net/ipv6/conf/" + sitPrefix + name + "/"
	return errors.Join(
		os.WriteFile(conf+"accept_ra", []byte("0"), 0o644),
		os.WriteFile(conf+"disable_ipv6", []byte("0"), 0o644))
}

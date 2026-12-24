//go:build linux

package netmgr

import (
	"net"
	"net/netip"
	"os"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// ownNetns runs the rest of the test in a network namespace of its own, or skips it.
// KSCALE_BPF_TEST is what the runner of the privileged tests sets.
func ownNetns(t *testing.T) {
	t.Helper()
	if os.Getenv("KSCALE_NETNS_TEST") != "1" && os.Getenv("KSCALE_BPF_TEST") != "1" {
		t.Skip("set KSCALE_NETNS_TEST=1 under `unshare -rn` (needs CAP_NET_ADMIN, ipip, sit)")
	}
	runtime.LockOSThread()
	home, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	ns, err := netns.New() // and enters it
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = netns.Set(home)
		home.Close()
		ns.Close()
		runtime.UnlockOSThread()
	})
}

// TestUpdateRemoteAcrossRestart drives the real VIPManager.UpdateRemote against
// the kernel: one IPIP decap tunnel per front (the setup the l4lb -> net
// peering reconcile pushes), reconciled against the kernel's own list, so a
// new manager (an agent restart: empty memory, tunnels still in the kernel)
// deletes the fronts no longer desired, keeps the rest without recreating
// them, and leaves links it does not own alone.
//
// Needs CAP_NET_ADMIN over a writable network namespace and the ipip module
// loaded; guarded so plain `go test ./...` skips it. Run with:
//
//	unshare -rn env KSCALE_NETNS_TEST=1 go test -run TestUpdateRemote ./netmgr/
func TestUpdateRemoteAcrossRestart(t *testing.T) {
	ownNetns(t)
	logger := discard()

	// A veth stands in for the physical NIC the VIP manager binds the tunnels to.
	la := netlink.NewLinkAttrs()
	la.Name = "kphys"
	if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: la, PeerName: "kpeer"}); err != nil {
		t.Fatalf("create veth: %v", err)
	}
	phys, err := netlink.LinkByName("kphys")
	if err != nil {
		t.Fatalf("LinkByName: %v", err)
	}
	addr, _ := netlink.ParseAddr(testLocal.String() + "/24")
	if err := netlink.AddrAdd(phys, addr); err != nil {
		t.Fatalf("AddrAdd: %v", err)
	}
	if err := netlink.LinkSetUp(phys); err != nil {
		t.Fatalf("LinkSetUp: %v", err)
	}
	newManager := func() *VIPManager {
		m, err := NewVIPManager()
		if err != nil {
			t.Fatalf("NewVIPManager: %v", err)
		}
		if err := m.BindToDevice("kphys", logger); err != nil {
			t.Fatalf("BindToDevice: %v", err)
		}
		return m
	}

	// An IPIP tunnel the agent does not own, on the same local address.
	other := &netlink.Iptun{
		LinkAttrs: netlink.LinkAttrs{Name: "other0"},
		Local:     testLocal.AsSlice(),
		Remote:    netip.MustParseAddr("203.0.113.99").AsSlice(),
	}
	if err := netlink.LinkAdd(other); err != nil {
		t.Fatalf("create unowned ipip: %v", err)
	}

	a := newManager()
	if err := a.UpdateRemote([]RemoteInfo{r1, r2}, logger); err != nil {
		t.Fatalf("A: UpdateRemote(r1, r2): %v", err)
	}
	if got := markedTunnels(t); len(got) != 2 {
		t.Fatalf("A: %d marked tunnels, want 2: %v", len(got), got)
	}
	r1Index := linkIndex(t, tunnelName(macR1))
	// Why planTunnels does not compare the parent.
	if p := mustLink(t, tunnelName(macR1)).Attrs().ParentIndex; p != 0 {
		t.Fatalf("A: r1's tunnel reads back with parent %d, want 0 (bound device %d)", p, a.PhyDev)
	}

	// The agent restarts: a new manager with empty memory; r2 left the
	// desired set while it was down.
	b := newManager()
	if err := b.UpdateRemote([]RemoteInfo{r1}, logger); err != nil {
		t.Fatalf("B: UpdateRemote(r1): %v", err)
	}
	got := markedTunnels(t)
	if len(got) != 1 || got[0].Attrs().Name != tunnelName(macR1) {
		t.Fatalf("B: marked tunnels %v, want only %s", got, tunnelName(macR1))
	}
	if idx := linkIndex(t, tunnelName(macR1)); idx != r1Index {
		t.Fatalf("B: r1's tunnel was recreated (ifindex %d -> %d)", r1Index, idx)
	}
	if mustLink(t, tunnelName(macR1)).Attrs().Flags&net.FlagUp == 0 {
		t.Fatalf("B: r1's tunnel is not up")
	}
	for _, name := range []string{"other0", "tunl0"} {
		if _, err := netlink.LinkByName(name); err != nil {
			t.Fatalf("B: unowned ipip %s was removed: %v", name, err)
		}
	}

	// Pushing the same set again changes nothing.
	if err := b.UpdateRemote([]RemoteInfo{r1}, logger); err != nil {
		t.Fatalf("B: UpdateRemote(r1) again: %v", err)
	}
	if idx := linkIndex(t, tunnelName(macR1)); idx != r1Index {
		t.Fatalf("B: repeated push recreated r1's tunnel")
	}

	// The front at r1's address comes back with another MAC: the old-name
	// tunnel is deleted and one under the new name takes the same remote.
	r1b := RemoteInfo{Address: addrR1, MacAddress: macR1b}
	if err := b.UpdateRemote([]RemoteInfo{r1b}, logger); err != nil {
		t.Fatalf("B: UpdateRemote(r1 with new MAC): %v", err)
	}
	got = markedTunnels(t)
	if len(got) != 1 || got[0].Attrs().Name != tunnelName(macR1b) {
		t.Fatalf("B: after MAC change marked tunnels %v, want only %s", got, tunnelName(macR1b))
	}
	if remote := got[0].(*netlink.Iptun).Remote; !remote.Equal(net.IP(addrR1.AsSlice())) {
		t.Fatalf("B: new tunnel remote %v, want %v", remote, addrR1)
	}

	// A tunnel from before the mark existed (hex name, group 0, our local
	// address) is adopted in place: marked, same ifindex.
	legacy := &netlink.Iptun{
		LinkAttrs: netlink.LinkAttrs{Name: tunnelName(macR2)},
		Local:     testLocal.AsSlice(),
		Remote:    addrR2.AsSlice(),
	}
	if err := netlink.LinkAdd(legacy); err != nil {
		t.Fatalf("create legacy tunnel: %v", err)
	}
	legacyIndex := linkIndex(t, tunnelName(macR2))
	if err := b.UpdateRemote([]RemoteInfo{r1b, r2}, logger); err != nil {
		t.Fatalf("B: UpdateRemote(r1b, r2): %v", err)
	}
	if got := markedTunnels(t); len(got) != 2 {
		t.Fatalf("B: legacy tunnel not adopted: %v", got)
	}
	if idx := linkIndex(t, tunnelName(macR2)); idx != legacyIndex {
		t.Fatalf("B: legacy tunnel was recreated instead of adopted")
	}

	// Someone deletes one tunnel and sets the other down: without a push, the next
	// Converge repairs both.
	if err := netlink.LinkDel(mustLink(t, tunnelName(macR1b))); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetDown(mustLink(t, tunnelName(macR2))); err != nil {
		t.Fatal(err)
	}
	b.Converge(logger)
	if got := markedTunnels(t); len(got) != 2 || mustLink(t, tunnelName(macR2)).Attrs().Flags&net.FlagUp == 0 {
		t.Fatalf("B: not repaired: %v", got)
	}

	// The bound device's address changes: Converge recreates the tunnels on the new
	// local address, and leaves them while the device has none.
	newLocal := netip.MustParseAddr("198.51.100.3")
	if err := netlink.AddrDel(phys, addr); err != nil {
		t.Fatalf("AddrDel: %v", err)
	}
	b.Converge(logger)
	if got := markedTunnels(t); len(got) != 2 {
		t.Fatalf("B: without an address: marked tunnels %v, want 2", got)
	}
	addr2, _ := netlink.ParseAddr(newLocal.String() + "/24")
	if err := netlink.AddrAdd(phys, addr2); err != nil {
		t.Fatalf("AddrAdd: %v", err)
	}
	b.Converge(logger)
	got = markedTunnels(t)
	if len(got) != 2 {
		t.Fatalf("B: after the address change marked tunnels %v, want 2", got)
	}
	for _, l := range got {
		if local := l.(*netlink.Iptun).Local; !local.Equal(net.IP(newLocal.AsSlice())) {
			t.Fatalf("B: after the address change %s has local %v, want %v", l.Attrs().Name, local, newLocal)
		}
	}

	// An empty desired set removes every owned tunnel and only those.
	if err := b.UpdateRemote(nil, logger); err != nil {
		t.Fatalf("B: UpdateRemote(nil): %v", err)
	}
	if got := markedTunnels(t); len(got) != 0 {
		t.Fatalf("B: after empty push marked tunnels %v", got)
	}
	if _, err := netlink.LinkByName("other0"); err != nil {
		t.Fatalf("B: unowned ipip other0 was removed: %v", err)
	}
}

// markedTunnels lists the IPIP links in TunnelGroup.
func markedTunnels(t *testing.T) []netlink.Link {
	t.Helper()
	links, err := netlink.LinkList()
	if err != nil {
		t.Fatalf("LinkList: %v", err)
	}
	var out []netlink.Link
	for _, l := range links {
		if _, ok := l.(*netlink.Iptun); ok && l.Attrs().Group == TunnelGroup {
			out = append(out, l)
		}
	}
	return out
}

func mustLink(t *testing.T, name string) netlink.Link {
	t.Helper()
	l, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatalf("LinkByName(%s): %v", name, err)
	}
	return l
}

func linkIndex(t *testing.T, name string) int { return mustLink(t, name).Attrs().Index }

// TestVIPFamilies: a node holds an IPv4 and an IPv6 VIP, each replaced only by one
// of its own family; the sit tunnels appear with the IPv6 VIP, follow the fronts and
// leave the IPIP ones alone. Run like TestUpdateRemoteAcrossRestart (needs the sit
// module too).
func TestVIPFamilies(t *testing.T) {
	ownNetns(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.WriteFile("/proc/sys/net/ipv6/conf/lo/disable_ipv6", []byte("0"), 0o644))
	must(netlink.LinkSetUp(mustLink(t, "lo")))
	la := netlink.NewLinkAttrs()
	la.Name = "kphys"
	must(netlink.LinkAdd(&netlink.Dummy{LinkAttrs: la}))
	addr, _ := netlink.ParseAddr(testLocal.String() + "/24")
	must(netlink.AddrAdd(mustLink(t, "kphys"), addr))
	must(netlink.LinkSetUp(mustLink(t, "kphys")))

	vips := func() string {
		t.Helper()
		addrs, err := netlink.AddrList(mustLink(t, "lo"), netlink.FAMILY_ALL)
		must(err)
		var out []string
		for _, a := range addrs {
			if !a.IP.IsLoopback() {
				out = append(out, a.IP.String())
			}
		}
		sort.Strings(out)
		return strings.Join(out, " ")
	}
	sits := func() (out []netlink.Link) {
		t.Helper()
		links, err := netlink.LinkList()
		must(err)
		for _, l := range links {
			if l.Type() == "sit" && l.Attrs().Group == TunnelGroup {
				out = append(out, l)
			}
		}
		return out
	}
	set := func(m *VIPManager, vip string) {
		t.Helper()
		a := netip.MustParseAddr(vip)
		must(m.UpdateVIP(netip.PrefixFrom(a, a.BitLen()), discard()))
	}
	manager := func() *VIPManager {
		t.Helper()
		m, err := NewVIPManager()
		must(err)
		must(m.BindToDevice("kphys", discard()))
		return m
	}

	m := manager()
	set(m, "192.0.2.10")
	must(m.UpdateRemote([]RemoteInfo{r1, r2}, discard()))
	if got := sits(); len(got) != 0 || len(markedTunnels(t)) != 2 {
		t.Fatalf("without an IPv6 VIP: %d sit tunnels, %d IPIP; want 0 and 2", len(got), len(markedTunnels(t)))
	}
	must(os.WriteFile("/proc/sys/net/ipv6/conf/default/disable_ipv6", []byte("1"), 0o644))
	set(m, "2001:db8::10")
	set(m, "192.0.2.11")
	if got := vips(); got != "192.0.2.11 2001:db8::10" {
		t.Fatalf("VIPs on lo after another IPv4 one: %s", got)
	}
	set(m, "2001:db8::11")
	if got := vips(); got != "192.0.2.11 2001:db8::11" {
		t.Fatalf("VIPs on lo: %s", got)
	}
	if got := sits(); len(got) != 2 || len(markedTunnels(t)) != 2 {
		t.Fatalf("with an IPv6 VIP: %d sit tunnels, %d IPIP; want 2 and 2", len(got), len(markedTunnels(t)))
	}
	index := linkIndex(t, sitPrefix+tunnelName(macR1))

	// A restarted agent, told of one front fewer, and of the VIP only later.
	m = manager()
	must(m.UpdateRemote([]RemoteInfo{r1}, discard()))
	got := sits()
	if len(got) != 1 || got[0].Attrs().Index != index {
		t.Fatalf("before the VIP is known: sit tunnels %v, want only the one with index %d", got, index)
	}
	set(m, "2001:db8::11")
	got = sits()
	if len(got) != 1 || got[0].Attrs().Index != index {
		t.Fatalf("after a restart: sit tunnels %v, want only the one with index %d", got, index)
	}
	if got[0].Attrs().Flags&net.FlagUp == 0 {
		t.Fatal("the sit tunnel is not up")
	}
	if p := got[0].(*netlink.Sittun).Proto; p != 41 {
		t.Fatalf("the sit tunnel takes protocol %d, want 41 only", p)
	}
	off, err := os.ReadFile("/proc/sys/net/ipv6/conf/" + got[0].Attrs().Name + "/disable_ipv6")
	must(err)
	if strings.TrimSpace(string(off)) != "0" {
		t.Fatal("IPv6 is off on the sit tunnel")
	}
	ra, err := os.ReadFile("/proc/sys/net/ipv6/conf/" + got[0].Attrs().Name + "/accept_ra")
	must(err)
	if strings.TrimSpace(string(ra)) != "0" {
		t.Fatalf("accept_ra = %s on the sit tunnel", ra)
	}

	// Sit tunnels that cannot be made keep the IPv6 VIP out of what is applied, and
	// fail its push, but not the push of the fronts (the IPv4 VIP's are in place).
	if got := m.AppliedVIPs(); len(got) != 1 || got[0].String() != "2001:db8::11" {
		t.Fatalf("applied VIPs %v", got)
	}
	sit := m.sit
	m.sit = noSit{sit}
	must(m.UpdateRemote([]RemoteInfo{r1, r2}, discard()))
	if got := m.AppliedVIPs(); len(got) != 0 {
		t.Fatalf("applied VIPs %v without the tunnels of the IPv6 one", got)
	}
	a := netip.MustParseAddr("2001:db8::11")
	if err := m.UpdateVIP(netip.PrefixFrom(a, 128), discard()); err == nil {
		t.Fatal("UpdateVIP says nothing of the missing tunnel")
	}
	// A retry puts them there once the kernel can, without a push.
	m.Converge(discard())
	if got := m.AppliedVIPs(); len(got) != 0 {
		t.Fatalf("applied VIPs %v after a retry that failed", got)
	}
	m.sit = sit
	m.Converge(discard())
	if got := m.AppliedVIPs(); len(got) != 1 || got[0] != a || len(sits()) != 2 {
		t.Fatalf("after the retry: applied VIPs %v, %d sit tunnels", got, len(sits()))
	}

	// VIPs that somebody took off lo come back without a push; another address there stays.
	must(netlink.AddrAdd(mustLink(t, "lo"), &netlink.Addr{IPNet: netlink.NewIPNet(net.IP{192, 0, 2, 77})}))
	for _, vip := range []string{"192.0.2.11", "2001:db8::11"} {
		must(netlink.AddrDel(mustLink(t, "lo"), &netlink.Addr{IPNet: netlink.NewIPNet(net.ParseIP(vip))}))
	}
	converged := func(want string) {
		t.Helper()
		m.Converge(discard())
		if got := vips(); got != want {
			t.Fatalf("addresses on lo after Converge: %s, want %s", got, want)
		}
	}
	converged("192.0.2.77 2001:db8::11") // this manager was told of the IPv6 VIP only
	set(m, "192.0.2.11")                 // replaces the other address
	must(netlink.AddrDel(mustLink(t, "lo"), &netlink.Addr{IPNet: netlink.NewIPNet(net.IP{192, 0, 2, 11})}))
	converged("192.0.2.11 2001:db8::11")

	// A replacement that fails is finished by Converge: the earlier VIP goes as well.
	m.VIPDevice = "none"
	b := netip.MustParsePrefix("192.0.2.12/32")
	if err := m.UpdateVIP(b, discard()); err == nil {
		t.Fatal("UpdateVIP on a device that is not there succeeded")
	}
	if got := m.AppliedVIPs(); len(got) != 1 || got[0] != a {
		t.Fatalf("applied VIPs %v after a replacement that failed", got)
	}
	m.VIPDevice = "lo"
	converged("192.0.2.12 2001:db8::11")
	if got := m.AppliedVIPs(); len(got) != 2 || got[0] != b.Addr() {
		t.Fatalf("applied VIPs %v after the replacement", got)
	}
	set(m, "192.0.2.11")

	// Deleted VIPs, by an agent that started after they were put there: each goes alone,
	// the IPv6 one with its tunnels. One that is not there is no error.
	m = manager()
	must(m.UpdateRemote([]RemoteInfo{r1}, discard()))
	for _, c := range []struct {
		vip, left string
		sits      int
	}{
		{"2001:db8::99", "192.0.2.11 2001:db8::11", 1}, // the one that is left is not known yet: its tunnel stays
		{"2001:db8::11", "192.0.2.11", 0},
		{"192.0.2.99", "192.0.2.11", 0},
		{"192.0.2.11", "", 0},
		{"192.0.2.11", "", 0},
	} {
		must(m.RemoveVIP(netip.MustParseAddr(c.vip), discard()))
		if got := vips(); got != c.left || len(sits()) != c.sits || len(markedTunnels(t)) != 1 {
			t.Fatalf("without %s: VIPs %q, %d sit tunnels, %d IPIP; want %q, %d and 1", c.vip, got, len(sits()), len(markedTunnels(t)), c.left, c.sits)
		}
	}
	must(m.RemoveVIP(netip.MustParseAddr("127.0.0.1"), discard()))
	if addrs, err := netlink.AddrList(mustLink(t, "lo"), netlink.FAMILY_V4); err != nil || len(addrs) != 1 {
		t.Fatalf("lo has %v (%v), want 127.0.0.1 left", addrs, err)
	}

	// Another one is left: its tunnels stay.
	set(m, "2001:db8::12")
	must(m.RemoveVIP(netip.MustParseAddr("2001:db8::11"), discard()))
	if got := vips(); got != "2001:db8::12" || len(sits()) != 1 {
		t.Fatalf("an earlier VIP deleted: VIPs %q, %d sit tunnels", got, len(sits()))
	}
	must(m.RemoveVIP(netip.MustParseAddr("2001:db8::12"), discard()))
	if got := m.AppliedVIPs(); len(got) != 0 || len(sits()) != 0 {
		t.Fatalf("all deleted: applied %v, %d sit tunnels", got, len(sits()))
	}
}

// noSit is a kernel without the sit module.
type noSit struct{ tunnelOps }

func (noSit) add(string, netip.Addr, netip.Addr, int) error { return unix.EOPNOTSUPP }

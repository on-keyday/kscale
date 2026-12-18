//go:build linux

package netmgr

import (
	"net"
	"net/netip"
	"os"
	"testing"

	"github.com/vishvananda/netlink"
)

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
	if os.Getenv("KSCALE_NETNS_TEST") != "1" {
		t.Skip("set KSCALE_NETNS_TEST=1 under `unshare -rn` (needs CAP_NET_ADMIN + ipip)")
	}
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
	t.Logf("r1 tunnel IFLA_LINK as read back: %d (bound dev %d)", mustLink(t, tunnelName(macR1)).Attrs().ParentIndex, a.PhyDev)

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

	// The bound device's address changes: rebinding recreates the tunnels on
	// the new local address.
	newLocal := netip.MustParseAddr("198.51.100.3")
	if err := netlink.AddrDel(phys, addr); err != nil {
		t.Fatalf("AddrDel: %v", err)
	}
	addr2, _ := netlink.ParseAddr(newLocal.String() + "/24")
	if err := netlink.AddrAdd(phys, addr2); err != nil {
		t.Fatalf("AddrAdd: %v", err)
	}
	if err := b.BindToDevice("kphys", logger); err != nil {
		t.Fatalf("B: rebind: %v", err)
	}
	got = markedTunnels(t)
	if len(got) != 2 {
		t.Fatalf("B: after rebind marked tunnels %v, want 2", got)
	}
	for _, l := range got {
		if local := l.(*netlink.Iptun).Local; !local.Equal(net.IP(newLocal.AsSlice())) {
			t.Fatalf("B: after rebind %s has local %v, want %v", l.Attrs().Name, local, newLocal)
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

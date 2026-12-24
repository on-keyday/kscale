package netdp

import (
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/on-keyday/kscale/internal/ebpfobj"
	"github.com/on-keyday/kscale/workload"
)

func TestKeyedRemotes(t *testing.T) {
	own, k1, k2 := workload.NodeKey{1}, workload.NodeKey{2}, workload.NodeKey{3}
	n1, n2 := netip.MustParseAddr("198.51.100.21"), netip.MustParseAddr("198.51.100.22")
	ep := func(name string, node netip.Addr, key workload.NodeKey) workload.RemoteEndpoint {
		return workload.RemoteEndpoint{Name: name, Node: node, NodeKey: key}
	}
	for _, c := range []struct {
		name string
		in   []workload.RemoteEndpoint
		want string // names kept
		errs []string
	}{
		{"both nodes keyed", []workload.RemoteEndpoint{ep("a", n1, k1), ep("b", n1, k1), ep("c", n2, k2)}, "a b c", nil},
		{"no key", []workload.RemoteEndpoint{ep("a", n1, workload.NodeKey{}), ep("c", n2, k2)}, "c", []string{"has no key"}},
		{"two nodes without a key", []workload.RemoteEndpoint{ep("a", n1, workload.NodeKey{}), ep("c", n2, workload.NodeKey{})}, "", []string{"has no key", "has no key"}},
		{"own key", []workload.RemoteEndpoint{ep("a", n1, own), ep("c", n2, k2)}, "c", []string{"own key"}},
		{"one key for two nodes", []workload.RemoteEndpoint{ep("a", n1, k1), ep("c", n2, k1)}, "", []string{"shares its key", "shares its key"}},
		{"two keys for one node", []workload.RemoteEndpoint{ep("a", n1, k1), ep("b", n1, k2)}, "", []string{"several keys"}},
	} {
		out, errs := keyedRemotes(c.in, own)
		var names []string
		for _, r := range out {
			names = append(names, r.Name)
		}
		if got := strings.Join(names, " "); got != c.want {
			t.Errorf("%s: kept %q, want %q", c.name, got, c.want)
		}
		if len(errs) != len(c.errs) {
			t.Errorf("%s: errors %v, want %d", c.name, errs, len(c.errs))
			continue
		}
		for i, e := range errs {
			if !strings.Contains(e.Error(), c.errs[i]) {
				t.Errorf("%s: error %q, want %q in it", c.name, e, c.errs[i])
			}
		}
	}
}

// A key gets the /32 of each pod placed on its node, and a peer that already is
// what it should be is recognised (it is then not written again).
func TestWantWGPeers(t *testing.T) {
	key := workload.NodeKey{2}
	rs := []workload.RemoteEndpoint{{Name: "r", Node: remoteNode, NodeKey: key, PodIP: podR}, {Name: "x", Node: remoteNode, NodeKey: key, PodIP: podX}}
	want := wantWGPeers(rs, map[[4]byte][4]byte{podR.As4(): remoteNode.As4(), podX.As4(): remoteNode.As4(), {10, 9, 9, 9}: otherNode.As4()})
	if len(want) != 1 || len(want[key].pods) != 2 || want[key].node != remoteNode {
		t.Fatalf("peers = %v, want R and X under the one key", want)
	}
	ep := netip.AddrPortFrom(remoteNode, 51820)
	n32 := func(a netip.Addr) net.IPNet { return net.IPNet{IP: a.AsSlice(), Mask: net.CIDRMask(32, 32)} }
	peer := func(e netip.AddrPort, ips ...net.IPNet) wgtypes.Peer {
		return wgtypes.Peer{Endpoint: net.UDPAddrFromAddrPort(e), AllowedIPs: ips}
	}
	for _, c := range []struct {
		name string
		p    wgtypes.Peer
		want bool
	}{
		{"same", peer(ep, n32(podX), n32(podR)), true},
		{"a pod missing", peer(ep, n32(podR)), false},
		{"another pod", peer(ep, n32(podR), n32(podA)), false},
		{"another node", peer(netip.AddrPortFrom(otherNode, 51820), n32(podR), n32(podX)), false},
		{"a wider prefix", peer(ep, n32(podR), net.IPNet{IP: podX.AsSlice(), Mask: net.CIDRMask(24, 32)}), false},
		{"no endpoint", wgtypes.Peer{AllowedIPs: []net.IPNet{n32(podR), n32(podX)}}, false},
	} {
		if got := want[key].matches(c.p, ep); got != c.want {
			t.Errorf("%s: matches = %v, want %v", c.name, got, c.want)
		}
	}
}

// With encryption required nothing leaves in IPIP and nothing is taken from it;
// without a device nothing leaves at all.
func TestXPeerRequiredEncryption(t *testing.T) {
	d := loadXPeerForTest(t)
	egress, ingress := d.coll.Programs["netdp_egress"], d.coll.Programs["netdp_ingress"]
	require := func(ifindex uint32) {
		t.Helper()
		if err := syncXPeerCfg(d.coll, xpeerConfig{Required: 1, WGIfindex: ifindex}); err != nil {
			t.Fatal(err)
		}
	}
	// B has a connection from R, made while IPIP was allowed.
	fromR := fromNode(remoteNode, podSend(podR, podB, 6, 40001, 8080, 0x10, false))
	if ret, _ := run(t, ingress, fromR); ret != tcActRedirect {
		t.Fatalf("IPIP before: verdict %d", ret)
	}
	request := toPeer(podA, 6, 40001, 7000, 0x02, false)
	reply := podSend(podB, podR, 6, 8080, 40001, 0x18, false)

	require(0)
	for name, in := range map[string][]byte{"request": request, "reply": reply} {
		if ret, _ := run(t, egress, in); ret != tcActShot {
			t.Errorf("%s without a device: verdict %d, want TC_ACT_SHOT", name, ret)
		}
	}
	if ret, _ := run(t, ingress, fromR); ret != tcActShot {
		t.Errorf("IPIP to a pod: verdict %d, want TC_ACT_SHOT", ret)
	}

	require(loIfindex)
	ret, out := run(t, egress, request)
	if ret != tcActRedirect {
		t.Fatalf("request: verdict %d, want TC_ACT_REDIRECT", ret)
	}
	verifyIPv4AndTCP(t, out[:len(request)], podA, podR) // DNATed, no outer header
	ret, out = run(t, egress, reply)
	if ret != tcActRedirect {
		t.Fatalf("reply: verdict %d, want TC_ACT_REDIRECT", ret)
	}
	verifyIPv4AndTCP(t, out[:len(reply)], podB, podR)
}

// An object built before encryption is refused while it is required: it would
// send in the clear.
func TestXPeerEncryptionRefusesOldObject(t *testing.T) {
	d := loadXPeerForTest(t)
	spec, err := ebpf.LoadCollectionSpec(objPath)
	if err != nil {
		t.Fatal(err)
	}
	delete(spec.Programs, wgProg)
	d.xcfg.Required = 1
	running := d.coll
	if err := d.loadSpec(spec, "old.o", ""); err == nil || d.coll != running {
		t.Fatalf("loadSpec of an object that cannot encrypt: %v, want it refused and the running one kept", err)
	} else if own := new(ebpfobj.Error); !errors.As(err, &own) {
		t.Errorf("%v: not told as the object's own fault", err)
	}
	d.xcfg.Required = 0
	if err := d.loadSpec(spec, "old.o", ""); err != nil {
		t.Fatalf("the same object when encryption is not required: %v", err)
	}
	if _, err := d.RequireEncryption(51820); err == nil {
		t.Error("RequireEncryption with an object that cannot encrypt: no error")
	}
	if d.xcfg.Required != 0 {
		t.Error("a refused RequireEncryption changed the state")
	}
}

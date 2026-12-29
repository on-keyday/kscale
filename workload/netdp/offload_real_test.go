package netdp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/on-keyday/kscale/workload"
	"github.com/on-keyday/kscale/workload/podnet"
)

const (
	ethtoolSGRO = 0x2c // ETHTOOL_SGRO
	udpSegment  = 103  // UDP_SEGMENT (linux/udp.h)
)

// TestXPeerRealHeadersNotLinear sends node B IPIP whose headers are not all in the
// skb's linear data, as a NIC driver that puts the payload in page fragments may hand
// it over: the datapath must read them all the same. BPF_PROG_TEST_RUN cannot make such
// an skb before Linux 6.19; a packet socket can (the header length of its
// virtio_net_hdr is what becomes linear), for a frame longer than a page.
func TestXPeerRealHeadersNotLinear(t *testing.T) {
	l := newWGLab(t)
	const mtu = 9000
	for _, d := range []struct {
		ns    netns.NsHandle
		names []string
	}{{l.nodeA, []string{"nic0"}}, {l.nodeB, []string{"nic0"}}, {l.m, []string{"nic0"}}, {l.lan, []string{"lanA", "lanB", "lanM", "br0"}}} {
		l.enter(d.ns, func() {
			for _, name := range d.names {
				if err := netlink.LinkSetMTU(mustLink(t, name), mtu); err != nil {
					t.Fatalf("MTU of %s: %v", name, err)
				}
			}
		})
	}
	if err := l.setRemote(l.nodeB, l.dB, l.remoteA(workload.NodeKey{})); err != nil {
		t.Fatal(err)
	}
	// B's port is the VIP's too, and M is an l4lb front.
	vip := netip.MustParseAddr("203.0.113.10")
	l.enter(l.nodeB, func() {
		eps := []workload.Endpoint{l.epsB[0]}
		eps[0].Ports = []workload.Port{{Proto: "udp", Port: 5353}}
		if err := errors.Join(l.dB.SetVIP(vip), l.dB.SetLBSources([]netip.Addr{labAddrM}), l.dB.SetEndpoints(eps)); err != nil {
			t.Fatal(err)
		}
	})

	for _, p := range []struct {
		name            string
		outer, src, dst netip.Addr
		counter         string
	}{
		{name: "peer", outer: labAddrA, src: labPodA, dst: labPodB, counter: "xpeer_in"},
		{name: "vip", outer: labAddrM, src: netip.MustParseAddr("192.0.2.7"), dst: vip, counter: "in_steered"},
	} {
		// Up to where the sender makes it linear: the Ethernet header; the outer IPv4
		// header; the inner one; the end.
		for _, linear := range []int{14, 34, 54, 0} {
			t.Run(fmt.Sprintf("%s/linear %d", p.name, linear), func(t *testing.T) {
				msg := make([]byte, 5000)
				copy(msg, fmt.Sprintf("%s %d", p.name, linear))
				before := counter(t, l.dB, p.counter)
				l.sendIPIP(t, p.outer, p.src, p.dst, msg, linear)
				// b reads the first 2048 bytes of a datagram.
				if !l.arrives(string(msg[:2048]), 2*time.Second) {
					t.Errorf("not delivered; %s %d -> %d, xpeer_in_denied %d", p.counter, before, counter(t, l.dB, p.counter), counter(t, l.dB, "xpeer_in_denied"))
				}
			})
		}
	}
	// A pod that is not declared is refused however the headers lie.
	t.Run("undeclared source", func(t *testing.T) {
		for _, linear := range []int{14, 34, 54, 0} {
			msg := make([]byte, 5000)
			copy(msg, fmt.Sprintf("undeclared %d", linear))
			before := counter(t, l.dB, "xpeer_in_denied")
			l.sendIPIP(t, labAddrA, labPodX, labPodB, msg, linear)
			for end := time.Now().Add(2 * time.Second); time.Now().Before(end) && counter(t, l.dB, "xpeer_in_denied") == before; {
				time.Sleep(10 * time.Millisecond)
			}
			if got := counter(t, l.dB, "xpeer_in_denied"); got != before+1 {
				t.Errorf("linear %d: xpeer_in_denied %d -> %d, want one more", linear, before, got)
			}
			if l.received(string(msg[:2048])) {
				t.Errorf("linear %d: delivered", linear)
			}
		}
	})
}

func mustLink(t *testing.T, name string) netlink.Link {
	t.Helper()
	l, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// sendIPIP sends node B, from M, a UDP datagram src -> dst port 5353 in IPIP from outer,
// with the first linear bytes of the frame in the skb's linear data (0: the whole frame).
func (l *wgLab) sendIPIP(t *testing.T, outer, src, dst netip.Addr, msg []byte, linear int) {
	t.Helper()
	udp := udpDatagram(src, dst, 40000, 5353, msg, false)
	inner := append(ipHeader(src, dst, 17, len(udp)), udp...)
	pkt := append(ipHeader(outer, labAddrB, 4, len(inner)), inner...)
	var mac net.HardwareAddr
	l.enter(l.nodeB, func() { mac = mustLink(t, "nic0").Attrs().HardwareAddr })
	l.enter(l.m, func() {
		nic := mustLink(t, "nic0").Attrs()
		frame := append(eth(mac, nic.HardwareAddr), pkt...)
		if linear == 0 {
			linear = len(frame)
		}
		// struct virtio_net_hdr: flags, gso_type, hdr_len (native byte order), ...
		vnet := make([]byte, 10)
		binary.NativeEndian.PutUint16(vnet[2:], uint16(linear))
		fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(fd)
		if err := unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_VNET_HDR, 1); err != nil {
			t.Fatal(err)
		}
		to := &unix.SockaddrLinklayer{Protocol: 0x0008, Ifindex: nic.Index, Halen: 6} // ETH_P_IP, network order
		copy(to.Addr[:], mac)
		if err := unix.Sendto(fd, append(vnet, frame...), 0, to); err != nil {
			t.Fatal(err)
		}
	})
}

// TestXPeerRealOffload runs what TestXPeerRealFullSize leaves out through two nodes in
// IPIP: UDP GSO (what quic-go sends with), GSO packets cut into segments on the way out
// of the node, as for a NIC that cannot segment IPIP itself, and segments put together
// again on the way in (GRO).
// e2e/compose/phase17_workload_xpeer_mtu.sh runs both tests in a privileged container.
func TestXPeerRealOffload(t *testing.T) {
	l := newWGLab(t)
	if err := l.setRemote(l.nodeA, l.dA, l.remoteB(workload.NodeKey{})); err != nil {
		t.Fatal(err)
	}
	if err := l.setRemote(l.nodeB, l.dB, l.remoteA(workload.NodeKey{})); err != nil {
		t.Fatal(err)
	}
	const segs = 8
	// batch sends segs datagrams of size bytes from pod a in one call, and says which of
	// them b got.
	batch := func(t *testing.T, c *net.UDPConn, name string, size int) (got int, err error) {
		t.Helper()
		var all []byte
		var want []string
		for i := range segs {
			d := bytes.Repeat([]byte{byte('a' + i)}, size)
			copy(d, fmt.Sprintf("%s %d", name, i))
			want = append(want, string(d))
			all = append(all, d...)
		}
		_, _, err = c.WriteMsgUDP(all, gsoControl(size), nil)
		end := time.Now().Add(time.Second)
		for _, d := range want {
			if l.arrives(d, time.Until(end)) {
				got++
			}
		}
		return got, err
	}
	dial := func(t *testing.T) *net.UDPConn {
		t.Helper()
		var c net.Conn
		var err error
		l.enter(l.podNsA, func() { c, err = net.Dial("udp4", podnet.GatewayIP.String()+":5353") })
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c.(*net.UDPConn)
	}
	// 1452: with 8 + 20 bytes of headers an inner packet of 1480, the most that fits.
	for _, size := range []int{1200, 1452} {
		t.Run(fmt.Sprintf("udp gso %d", size), func(t *testing.T) {
			in := counter(t, l.dB, "xpeer_in")
			if got, err := batch(t, dial(t), fmt.Sprint("whole ", size), size); err != nil || got != segs {
				t.Errorf("%d of %d datagrams arrived (%v)", got, segs, err)
			}
			if n := counter(t, l.dB, "xpeer_in") - in; n != 1 {
				t.Errorf("node B took %d packets, want one GSO packet", n)
			}
		})
	}

	// Longer than nic0 now takes whole: the kernel segments in software.
	for _, ns := range []netns.NsHandle{l.nodeA, l.nodeB} {
		l.enter(ns, func() {
			if err := netlink.LinkSetGSOMaxSize(mustLink(t, "nic0"), 1500); err != nil {
				t.Fatal(err)
			}
		})
	}
	for _, size := range []int{1200, 1452} {
		t.Run(fmt.Sprintf("udp gso %d segmented by the node", size), func(t *testing.T) {
			in := counter(t, l.dB, "xpeer_in")
			if got, err := batch(t, dial(t), fmt.Sprint("cut ", size), size); err != nil || got != segs {
				t.Errorf("%d of %d datagrams arrived (%v)", got, segs, err)
			}
			if n := counter(t, l.dB, "xpeer_in") - in; n != segs {
				t.Errorf("node B took %d packets, want %d", n, segs)
			}
		})
	}
	// Datagrams that fit the pod's MTU but not the tunnel: none may leave too big
	// for the LAN; the socket learns the tunnel's MTU.
	t.Run("udp gso too big", func(t *testing.T) {
		c := dial(t)
		raw, err := c.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		out, big := counter(t, l.dA, "xpeer_out"), counter(t, l.dA, "xpeer_too_big")
		if got, err := batch(t, c, "big", 1472); got != 0 {
			t.Errorf("%d datagrams of 1472 bytes arrived (%v)", got, err)
		}
		if o, b := counter(t, l.dA, "xpeer_out")-out, counter(t, l.dA, "xpeer_too_big")-big; o != 0 || b != 1 {
			t.Errorf("xpeer_out +%d, xpeer_too_big +%d, want +0 and +1", o, b)
		}
		mtu := 0
		if cerr := raw.Control(func(fd uintptr) { mtu, err = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_MTU) }); cerr != nil || err != nil || mtu != 1480 {
			t.Errorf("IP_MTU = %d (%v, %v), want 1480", mtu, cerr, err)
		}
	})
	t.Run("tcp segmented by the node", func(t *testing.T) {
		in := counter(t, l.dB, "xpeer_in")
		l.echoTCP(t, "cut ")
		if n := counter(t, l.dB, "xpeer_in") - in; n < (1<<20)/1448 {
			t.Errorf("node B took %d packets for 1 MiB: they were not segmented", n)
		}
	})
	t.Run("tcp put together by the receiving node", func(t *testing.T) {
		for _, ns := range []netns.NsHandle{l.nodeA, l.nodeB} {
			l.enter(ns, func() { ethtoolSet(t, "nic0", ethtoolSGRO, 1) })
		}
		// A veth takes packets through GRO only from a peer without TSO.
		l.enter(l.lan, func() { offloadOff(t, "lanA"); offloadOff(t, "lanB") })
		in := counter(t, l.dB, "xpeer_in")
		l.echoTCP(t, "gro ")
		// Fewer than the segments that carry 1 MiB: some came in as one.
		n := counter(t, l.dB, "xpeer_in") - in
		t.Logf("node B took %d packets for 1 MiB", n)
		if n >= (1<<20)/1448 {
			t.Errorf("node B took %d packets for 1 MiB: none were put together", n)
		}
	})
}

// gsoControl is the control message that has one send cut into datagrams of size bytes.
func gsoControl(size int) []byte {
	b := make([]byte, unix.CmsgSpace(2))
	h := (*unix.Cmsghdr)(unsafe.Pointer(&b[0]))
	h.Level, h.Type = unix.IPPROTO_UDP, udpSegment
	h.SetLen(unix.CmsgLen(2))
	binary.NativeEndian.PutUint16(b[unix.CmsgLen(0):], uint16(size))
	return b
}

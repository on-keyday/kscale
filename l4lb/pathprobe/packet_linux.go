package pathprobe

import (
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// openPacket returns a packet socket on iface: Write sends a frame, Read returns the
// next frame that is an ICMP echo reply with this identifier. It needs CAP_NET_RAW.
//
// A packet socket and not a raw IP one: the frame leaves with the MAC addresses the
// balancer uses, not with what the kernel would resolve, and the reply is seen
// before the front's own rp_filter and firewall. (The ARP request that a node may send
// before it is not: docs/l4lb-path-probe.md.)
func openPacket(iface string, id uint16) (io.ReadWriteCloser, error) {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, err
	}
	// Protocol 0: nothing is received before the filter is in place and bind names one.
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("socket (needs CAP_NET_RAW): %w", err)
	}
	f := os.NewFile(uintptr(fd), "packet:"+iface)
	filter, err := replyFilter(id)
	if err != nil {
		f.Close()
		return nil, err
	}
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &prog); err != nil {
		f.Close()
		return nil, fmt.Errorf("socket filter: %w", err)
	}
	const ipBigEndian = unix.ETH_P_IP>>8 | unix.ETH_P_IP&0xff<<8
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: ipBigEndian, Ifindex: ifi.Index}); err != nil {
		f.Close()
		return nil, fmt.Errorf("bind: %w", err)
	}
	return packetConn{f}, nil
}

// packetConn does not wait for an interface that does not send: the prober has other
// destinations, and probes that are over to settle.
type packetConn struct{ *os.File }

func (c packetConn) Write(frame []byte) (int, error) {
	if err := c.SetWriteDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		return 0, err
	}
	return c.File.Write(frame)
}

// replyFilter accepts unfragmented ICMP echo replies with this identifier, so that the
// rest of the node's traffic does not wake the agent.
func replyFilter(id uint16) ([]unix.SockFilter, error) {
	raw, err := bpf.Assemble([]bpf.Instruction{
		bpf.LoadAbsolute{Off: ethernetLen + 9, Size: 1},
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: protoICMP, SkipTrue: 8},
		bpf.LoadAbsolute{Off: ethernetLen + 6, Size: 2},
		bpf.JumpIf{Cond: bpf.JumpBitsSet, Val: 0x3fff, SkipTrue: 6}, // MF, fragment offset
		bpf.LoadMemShift{Off: ethernetLen},
		bpf.LoadIndirect{Off: ethernetLen, Size: 2}, // type, code
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: icmpEchoReply << 8, SkipTrue: 3},
		bpf.LoadIndirect{Off: ethernetLen + 4, Size: 2},
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: uint32(id), SkipTrue: 1},
		bpf.RetConstant{Val: 1 << 18},
		bpf.RetConstant{Val: 0},
	})
	if err != nil {
		return nil, err
	}
	out := make([]unix.SockFilter, len(raw))
	for i, r := range raw {
		out[i] = unix.SockFilter{Code: r.Op, Jt: r.Jt, Jf: r.Jf, K: r.K}
	}
	return out, nil
}

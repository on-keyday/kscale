package podnet

import (
	"encoding/binary"
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

// NewFenceProgram builds the program that fences what a pod sends: TC_ACT_OK
// for ARP (the node resolves the pod's MAC, as netdp's egress program allows),
// and TC_ACT_SHOT for everything else. It needs no maps and no object file, so
// the CNI plugin and workloadagent build the same one. name (at most 15 chars)
// is what bpftool shows: GuardProgName for the CNI's pod guard, netdp's own name
// for its fence, so the two can be told apart on a veth.
func NewFenceProgram(name string) (*ebpf.Program, error) {
	prog, err := ebpf.NewProgram(fenceSpec(name))
	if err != nil {
		return nil, fmt.Errorf("build fence program: %w", err)
	}
	return prog, nil
}

func fenceSpec(name string) *ebpf.ProgramSpec {
	// __sk_buff.protocol holds the frame's EtherType in network order.
	arp := int32(binary.NativeEndian.Uint16([]byte{0x08, 0x06}))
	return &ebpf.ProgramSpec{
		Name:    name,
		Type:    ebpf.SchedCLS,
		License: "GPL",
		Instructions: asm.Instructions{
			asm.LoadMem(asm.R0, asm.R1, 16, asm.Word), // offsetof(struct __sk_buff, protocol)
			asm.JEq.Imm(asm.R0, arp, "pass"),
			asm.Mov.Imm(asm.R0, 2), // TC_ACT_SHOT
			asm.Return(),
			asm.Mov.Imm(asm.R0, 0).WithSymbol("pass"), // TC_ACT_OK
			asm.Return(),
		},
	}
}

// NewNoForwardProgram builds the program that keeps routed traffic away from a
// pod, for the tcx egress of its host veth (what the node sends toward the
// pod): TC_ACT_SHOT for a packet the node received on another interface and
// forwards (its ingress ifindex is set), TC_ACT_OK for what the node itself
// sends (ARP, local_ports relay connections). The datapath's VIP steering does
// not pass here: bpf_redirect_peer hands the packet to the pod's end directly.
func NewNoForwardProgram(name string) (*ebpf.Program, error) {
	prog, err := ebpf.NewProgram(noForwardSpec(name))
	if err != nil {
		return nil, fmt.Errorf("build no-forward program: %w", err)
	}
	return prog, nil
}

func noForwardSpec(name string) *ebpf.ProgramSpec {
	return &ebpf.ProgramSpec{
		Name:    name,
		Type:    ebpf.SchedCLS,
		License: "GPL",
		Instructions: asm.Instructions{
			asm.LoadMem(asm.R0, asm.R1, 36, asm.Word), // offsetof(struct __sk_buff, ingress_ifindex)
			asm.JEq.Imm(asm.R0, 0, "pass"),
			asm.Mov.Imm(asm.R0, 2), // TC_ACT_SHOT
			asm.Return(),
			asm.Mov.Imm(asm.R0, 0).WithSymbol("pass"), // TC_ACT_OK
			asm.Return(),
		},
	}
}

// LocalGateProgName is what bpftool shows for NewLocalGateProgram.
const LocalGateProgName = "kscale_lgate"

// NewLocalGateProgram builds the program that keeps the node's own processes from
// TCP connections to a pod, but for those of the user uid (the agent, whose
// local_ports relay checks who is calling), for the tcx egress of the pod's host
// veth. Unless a socket of uid sent it, it drops a TCP packet over IPv4 (local_ports
// are IPv4) that opens a connection, comes from a stream socket or is a fragment. The
// packets of open connections too: the SYN may have passed while there was no gate,
// and the pod repeats its SYN-ACK for a while. What the kernel sends for a connection
// without its socket passes (a RST, a SYN-ACK, the ACKs of TIME_WAIT), or the pod's
// end of the agent's own connections would not close. It also drops every frame that
// is neither IPv4, IPv6 nor ARP (a VLAN tag with ID 0 would hide an IPv4 packet that
// the pod's end accepts). What it does not drop goes on to the next program of the
// chain (TCX_NEXT): NewNoForwardProgram's must still decide.
//
// By the socket's uid, not by a mark that the relay sets: since Linux 5.17
// CAP_NET_RAW is enough to set any mark, and containers on the host network have it
// by default. The EtherType is read from the frame, since a packet socket chooses
// __sk_buff.protocol freely. Still, this is a gate for ordinary sockets: with
// CAP_NET_RAW, PACKET_QDISC_BYPASS sends past every tc and tcx program.
func NewLocalGateProgram(uid uint32) (*ebpf.Program, error) {
	if uid == 65534 {
		// bpf_get_socket_uid's answer for a packet that has no socket, too.
		return nil, fmt.Errorf("local port gate: cannot tell uid %d from no uid", uid)
	}
	prog, err := ebpf.NewProgram(localGateSpec(uid))
	if err != nil {
		return nil, fmt.Errorf("build local port gate program: %w", err)
	}
	return prog, nil
}

func localGateSpec(uid uint32) *ebpf.ProgramSpec {
	const (
		eth = -40 // on the stack: the Ethernet header and 20 bytes of IPv4
		ip  = eth + 14
	)
	// load reads n bytes at R7 of the packet to the stack; too short a packet
	// goes to orElse.
	load := func(to int32, n int32, orElse string) asm.Instructions {
		return asm.Instructions{
			asm.Mov.Reg(asm.R1, asm.R6),
			asm.Mov.Reg(asm.R2, asm.R7),
			asm.Mov.Reg(asm.R3, asm.RFP),
			asm.Add.Imm(asm.R3, to),
			asm.Mov.Imm(asm.R4, n),
			asm.FnSkbLoadBytes.Call(),
			asm.JNE.Imm(asm.R0, 0, orElse),
		}
	}
	insns := asm.Instructions{
		asm.Mov.Reg(asm.R6, asm.R1),
		asm.FnGetSocketUid.Call(),
		asm.LoadImm(asm.R1, int64(uid), asm.DWord),
		asm.JEq.Reg(asm.R0, asm.R1, "next"),
		asm.Mov.Imm(asm.R7, 0),
	}
	insns = append(insns, load(eth, 14, "drop")...)
	insns = append(insns,
		// The EtherType, in host order.
		asm.LoadMem(asm.R0, asm.RFP, eth+12, asm.Byte),
		asm.LSh.Imm(asm.R0, 8),
		asm.LoadMem(asm.R1, asm.RFP, eth+13, asm.Byte),
		asm.Or.Reg(asm.R0, asm.R1),
		asm.JEq.Imm(asm.R0, 0x0806, "next"), // ARP
		asm.JEq.Imm(asm.R0, 0x86dd, "next"), // IPv6
		asm.JNE.Imm(asm.R0, 0x0800, "drop"),
		asm.Mov.Imm(asm.R7, 14),
	)
	insns = append(insns, load(ip, 20, "drop")...)
	insns = append(insns,
		asm.LoadMem(asm.R0, asm.RFP, ip+9, asm.Byte),
		asm.JNE.Imm(asm.R0, 6, "next"), // not TCP
		// More fragments, or an offset: the flags may be in another one.
		asm.LoadMem(asm.R0, asm.RFP, ip+6, asm.Byte),
		asm.And.Imm(asm.R0, 0x3f),
		asm.JNE.Imm(asm.R0, 0, "drop"),
		asm.LoadMem(asm.R0, asm.RFP, ip+7, asm.Byte),
		asm.JNE.Imm(asm.R0, 0, "drop"),
		// The TCP flags, behind the IPv4 options.
		asm.LoadMem(asm.R7, asm.RFP, ip, asm.Byte),
		asm.And.Imm(asm.R7, 0x0f),
		asm.LSh.Imm(asm.R7, 2),
		asm.Add.Imm(asm.R7, 14+13),
	)
	insns = append(insns, load(ip, 1, "drop")...)
	insns = append(insns,
		asm.LoadMem(asm.R0, asm.RFP, ip, asm.Byte),
		asm.And.Imm(asm.R0, 0x16),         // SYN, RST, ACK
		asm.JEq.Imm(asm.R0, 0x02, "drop"), // SYN alone
		asm.And.Imm(asm.R0, 0x04),
		asm.JNE.Imm(asm.R0, 0, "next"),              // RST
		asm.LoadMem(asm.R1, asm.R6, 168, asm.DWord), // offsetof(struct __sk_buff, sk)
		asm.JEq.Imm(asm.R1, 0, "next"),
		asm.FnSkFullsock.Call(),
		asm.JEq.Imm(asm.R0, 0, "next"),
		asm.LoadMem(asm.R0, asm.R0, 8, asm.Word),   // offsetof(struct bpf_sock, type)
		asm.JEq.Imm(asm.R0, 1, "drop"),             // SOCK_STREAM; the kernel's own is SOCK_RAW
		asm.Mov.Imm(asm.R0, -1).WithSymbol("next"), // TCX_NEXT
		asm.Return(),
		asm.Mov.Imm(asm.R0, 2).WithSymbol("drop"), // TC_ACT_SHOT
		asm.Return(),
	)
	return &ebpf.ProgramSpec{Name: LocalGateProgName, Type: ebpf.SchedCLS, License: "GPL", Instructions: insns}
}

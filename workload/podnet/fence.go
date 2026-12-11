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

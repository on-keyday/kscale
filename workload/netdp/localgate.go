package netdp

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"

	"github.com/on-keyday/kscale/workload"
	"github.com/on-keyday/kscale/workload/podnet"
)

// The gate of local_ports that name their callers ("uid="): the relay checks who
// connects to 127.0.0.1:<host port>, but the pod answers every process of the node
// from the declared port. The relay's host route takes all of them to the pod, and
// where rp_filter is 0 a socket bound to the host veth (SO_BINDTODEVICE, which needs
// no privilege) gets there without a route. The gate (podnet.NewLocalGateProgram), on
// what the node sends to such a pod, leaves the agent's user as the only one that can
// have a connection.
//
// While netdp_local_out has an entry of such a pod, its gate is there: SetEndpoints
// attaches the gate before it writes the entries, writes none if it cannot, and
// removes the gate after them. With NewPinned the entries outlive the agent, and so
// does the gate (link_gate_<host veth>). The entries of an object that this agent
// cannot drive (frozen) stay whatever happens to the gate.
//
// It is at the head of the host veth's tcx egress, ahead of the CNI plugin's
// no-forward guard.

const pinGatePfx = "link_gate_"

// localGate is the gate on one host veth.
type localGate struct {
	link    link.Link
	ifindex int
	current bool // runs this process's program (false: taken over from a pin)
}

// newGateProgram is replaced by a test.
var newGateProgram = podnet.NewLocalGateProgram

// namesCallers is true when any of the ports is for certain users only.
func namesCallers(ports []workload.LocalPort) bool {
	return slices.ContainsFunc(ports, func(p workload.LocalPort) bool { return p.Callers != nil })
}

// gateLocked makes this process's user the only one of the node that can have TCP
// connections to the pod behind the host veth name, at ifindex idx. If it fails, a
// gate that was there stays.
func (d *Datapath) gateLocked(name string, idx int) error {
	g := d.gates[name]
	if g != nil && g.ifindex == idx && g.current {
		return nil
	}
	prog, err := newGateProgram(d.gateUID)
	if err != nil {
		return fmt.Errorf("netdp: %w", err)
	}
	defer prog.Close() // the link holds it
	if g != nil && g.ifindex == idx {
		if err := g.link.Update(prog); err != nil {
			return fmt.Errorf("netdp: update the local port gate on %s: %w", name, err)
		}
		g.current = true
		return nil
	}
	l, err := link.AttachTCX(link.TCXOptions{Interface: idx, Program: prog, Attach: ebpf.AttachTCXEgress, Anchor: link.Head()})
	if err != nil {
		return fmt.Errorf("netdp: attach the local port gate on %s: %w", name, err)
	}
	if d.pinDir != "" {
		if err := d.pinReplace(l, filepath.Join(d.pinDir, pinGatePfx+name)); err != nil {
			_ = l.Close()
			return fmt.Errorf("netdp: pin the local port gate: %w", err)
		}
	}
	if g != nil { // of an earlier veth of that name
		_ = g.link.Close()
	}
	d.gates[name] = &localGate{link: l, ifindex: idx, current: true}
	return nil
}

// ungateLocked removes the gate of every host veth that is not in keep. The running
// object must not let their pods answer the node any more, unless everybody may connect.
func (d *Datapath) ungateLocked(keep map[string]bool) error {
	var errs []error
	for name, g := range d.gates {
		if keep[name] {
			continue
		}
		if d.pinDir != "" {
			d.removePin(filepath.Join(d.pinDir, pinGatePfx+name))
		}
		if err := g.link.Close(); err != nil {
			errs = append(errs, fmt.Errorf("netdp: remove the local port gate on %s: %w", name, err))
		}
		delete(d.gates, name)
	}
	return errors.Join(errs...)
}

// adoptGateLocked takes over the gate pinned as pin by an earlier agent. The pin is
// removed only if its veth is gone: otherwise the pod may still answer. A netlink
// call that could not answer is not the veth being gone, so the gate is taken over
// too. It gets this agent's program at once: the first sync may be long in coming, and
// the earlier agent may have run as another user, whom its program lets through.
func (d *Datapath) adoptGateLocked(pin string) {
	path := filepath.Join(d.pinDir, pin)
	veth := strings.TrimPrefix(pin, pinGatePfx)
	l, idx, _, err := loadPinnedTCX(path)
	if err != nil {
		if l != nil {
			l.Close()
		}
		d.logger.Warn("netdp: pinned local port gate left as it is", "pin", path, "error", err)
		return
	}
	if err := checkVeth(veth, idx); err != nil {
		if errors.Is(err, errVethGone) {
			l.Close()
			d.logger.Info("netdp: pinned local port gate dropped", "pin", path, "reason", err)
			removePinFile(path)
			return
		}
		d.logger.Warn("netdp: pinned local port gate taken over, its veth could not be checked", "pin", path, "error", err)
	}
	d.gates[veth] = &localGate{link: l, ifindex: int(idx)}
	d.pins[path] = l
	if err := d.gateLocked(veth, int(idx)); err != nil {
		d.logger.Warn("netdp: pinned local port gate runs the earlier agent's program until the first sync", "pin", path, "error", err)
	}
}

// agentUID is the user whose sockets the gate lets through.
func agentUID() uint32 { return uint32(os.Geteuid()) }

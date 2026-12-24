package netdp

import (
	"errors"
	"fmt"
	"net"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"github.com/on-keyday/kscale/workload/podnet"
)

// Unguarded lists the pod host veths on the node, those of pods this Datapath
// does not know included, on which the CNI plugin's pod guard is not attached,
// as "<veth> ingress" (what the pod sends) and "<veth> egress" (what is routed
// to it).
//
// It sees less than podnet.CheckGuard, which needs root: with CAP_NET_ADMIN the
// kernel gives the IDs of what is attached, not the programs. So any program
// behind netdp's own (the egress program on the ingress, the local port gate on the
// egress) counts as the guard. Which program it is, kscale-cni ensure-guards checks.
//
// A veth that is not up is left out: the plugin attaches the guard before it
// brings the veth up. The error lists what could not be looked at.
func (d *Datapath) Unguarded() ([]string, error) {
	// The lock keeps netdp's own links as they are between their IDs and the query.
	d.mu.Lock()
	defer d.mu.Unlock()
	var missing []string
	var errs []error
	veths, err := podnet.HostVeths()
	if err != nil { // look at those that were listed
		errs = append(errs, fmt.Errorf("netdp: pod guards: %w", err))
	}
	for _, l := range veths {
		name, idx := l.Attrs().Name, l.Attrs().Index
		if l.Attrs().Flags&net.FlagUp == 0 {
			continue
		}
		for _, h := range []struct {
			name   string
			attach ebpf.AttachType
		}{{"ingress", ebpf.AttachTCXIngress}, {"egress", ebpf.AttachTCXEgress}} {
			ok, err := d.guardedLocked(name, idx, h.attach)
			if errors.Is(err, unix.ENODEV) {
				break // the pod went meanwhile
			}
			if err != nil {
				errs = append(errs, fmt.Errorf("netdp: pod guard on %s %s: %w", name, h.name, err))
			} else if !ok {
				missing = append(missing, name+" "+h.name)
			}
		}
	}
	return missing, errors.Join(errs...)
}

// guardedLocked reports whether the last program of the chain, where the guard
// is, is there and not netdp's own.
func (d *Datapath) guardedLocked(veth string, ifindex int, attach ebpf.AttachType) (bool, error) {
	res, err := link.QueryPrograms(link.QueryOptions{Target: ifindex, Attach: attach})
	if err != nil {
		return false, err
	}
	if len(res.Programs) == 0 {
		return false, nil
	}
	own := d.vethLinks[veth]
	if attach == ebpf.AttachTCXEgress {
		own = nil
		if g := d.gates[veth]; g != nil && g.ifindex == ifindex {
			own = g.link
		}
	}
	if own == nil {
		return true, nil
	}
	info, err := own.Info()
	if err != nil {
		return false, fmt.Errorf("own link: %w", err)
	}
	last, _ := res.Programs[len(res.Programs)-1].LinkID()
	return last != info.ID, nil
}

package netdp

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/cilium/ebpf"
)

// The SNAT source ports are above the kernel's default ip_local_port_range, but a node
// may have a wider one. The kernel then gives the node's own sockets ports of the SNAT
// range too, and a reply to one that shares its port and remote endpoint with a pod's
// session goes to the pod. So the SNAT range is added to ip_local_reserved_ports, which
// the kernel leaves out when it chooses a port itself. A program that binds one of
// these ports by number still gets it.

// localPortsLeft is how many ports the node's own sockets must still have to choose
// from: with fewer, nothing is reserved.
const localPortsLeft = 1024

const procIPv4 = "/proc/sys/net/ipv4/"

// localPortsDir is another directory in tests that must not change their host.
var localPortsDir = procIPv4

type portRange struct{ Lo, Hi int }

// reserveSNATPortsLocked keeps the node's own sockets off the SNAT ports while pods
// have egress through coll (nil: nothing runs). It runs again with every sweep: a host may apply its sysctl
// settings later, and they replace the list.
func (d *Datapath) reserveSNATPortsLocked(coll *ebpf.Collection) {
	if coll == nil || coll.Maps["netdp_snat"] == nil || len(d.egressPodsLocked()) == 0 {
		d.snatPortsOpen, d.snatPortsErr = 0, ""
		return
	}
	snat := portRange{int(d.snat.PortLo), int(d.snat.PortHi)}
	added, open, err := reserveLocalPorts(snat)
	d.snatPortsOpen = open
	if added {
		d.logger.Info("netdp: egress SNAT ports added to ip_local_reserved_ports", "lo", snat.Lo, "hi", snat.Hi)
	}
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	if msg != d.snatPortsErr && err != nil { // not with every sweep
		d.logger.Warn("netdp: the node's own sockets can get ports of the egress SNAT", "ports", open, "error", err)
	}
	d.snatPortsErr = msg
}

// reserveLocalPorts reserves the ports of snat if the kernel would choose from them. It
// returns whether it had to, and how many of them the kernel may still choose (all, if
// that cannot be read); none if err is nil.
func reserveLocalPorts(snat portRange) (added bool, open int, err error) {
	all := snat.Hi - snat.Lo + 1
	local, reserved, err := readLocalPorts()
	if err != nil {
		return false, all, err
	}
	open = countOpen(snat, local, reserved)
	if open == 0 {
		return false, 0, nil
	}
	if left := countOpen(local, local, append(reserved, snat)); left < localPortsLeft {
		return false, open, fmt.Errorf("not reserved: ip_local_port_range %d-%d would leave the node %d ports, less than %d", local.Lo, local.Hi, left, localPortsLeft)
	}
	if err := addReserved(snat); err != nil {
		return false, open, err
	}
	if local, reserved, err = readLocalPorts(); err != nil {
		return false, all, err
	}
	if open = countOpen(snat, local, reserved); open > 0 {
		return false, open, errors.New("ip_local_reserved_ports does not hold what was written")
	}
	return true, 0, nil
}

// addReserved adds r to ip_local_reserved_ports. A write at offset 0 replaces the list;
// one further on is the rest of a long list to the kernel (proc_do_large_bitmap), which
// adds it to what is there. So nothing that someone else reserves meanwhile is lost, as
// it would be if the list were read and written back.
func addReserved(r portRange) error {
	f, err := os.OpenFile(localPortsDir+"ip_local_reserved_ports", os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	_, err = f.WriteAt(fmt.Appendf(nil, "%d-%d\n", r.Lo, r.Hi), 1)
	return errors.Join(err, f.Close())
}

func readLocalPorts() (local portRange, reserved []portRange, err error) {
	b, err := os.ReadFile(localPortsDir + "ip_local_port_range")
	if err != nil {
		return local, nil, err
	}
	if _, err := fmt.Sscan(string(b), &local.Lo, &local.Hi); err != nil {
		return local, nil, fmt.Errorf("ip_local_port_range %q: %w", b, err)
	}
	f, err := os.Open(localPortsDir + "ip_local_reserved_ports")
	if err != nil {
		return local, nil, err
	}
	defer f.Close()
	// In one read: the kernel cuts the list to the buffer and has no more after it.
	// 32768 ranges are the most there can be, of 6 bytes each.
	buf := make([]byte, 256<<10)
	n, err := f.Read(buf)
	if err != nil && err != io.EOF {
		return local, nil, err
	}
	reserved, err = parsePortRanges(string(buf[:n]))
	return local, reserved, err
}

// parsePortRanges reads a list such as "8080,9000-9100".
func parsePortRanges(s string) ([]portRange, error) {
	var out []portRange
	if s = strings.TrimSpace(s); s == "" {
		return nil, nil
	}
	for _, p := range strings.Split(s, ",") {
		lo, hi, isRange := strings.Cut(p, "-")
		if !isRange {
			hi = lo
		}
		l, err1 := strconv.Atoi(lo)
		h, err2 := strconv.Atoi(hi)
		if err := errors.Join(err1, err2); err != nil {
			return nil, fmt.Errorf("ip_local_reserved_ports: %w", err)
		}
		out = append(out, portRange{l, h})
	}
	return out, nil
}

// countOpen is how many ports of r are in local and not in reserved.
func countOpen(r, local portRange, reserved []portRange) int {
	n := 0
ports:
	for p := max(r.Lo, local.Lo); p <= min(r.Hi, local.Hi); p++ {
		for _, x := range reserved {
			if x.Lo <= p && p <= x.Hi {
				continue ports
			}
		}
		n++
	}
	return n
}

package workload

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// MaxPeerPorts is how many Spec.PeerPorts entries one container may declare.
const MaxPeerPorts = 64

// MaxPeerGroups is how many groups one container may be in.
const MaxPeerGroups = 8

// MaxPeerCallers is how many (port, calling container) pairs the peer_ports of one
// container may come to once its groups are replaced by their members. The control
// plane checks it at apply; the datapath holds 8192 of them for the whole node.
const MaxPeerCallers = 1024

// peerGroupPrefix marks a From that names a group and not a container.
const peerGroupPrefix = "group:"

var peerGroupName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)

// PeerPort is one parsed Spec.PeerPorts entry: the container From (another
// pod-network container on the same node, by name) may reach this container's
// Proto Port, dialling the pods' gateway address (podnet.GatewayIP) on that
// port. The datapath (workload/netdp) passes those connections and their
// replies and nothing else between the two pods.
type PeerPort struct {
	Proto string // "tcp" | "udp"
	Port  uint16
	From  string // container name, or "group:<name>": every container in that peer group
}

// Group is the group From names; "" and false when it names a container.
func (p PeerPort) Group() (name string, ok bool) {
	if name, ok = strings.CutPrefix(p.From, peerGroupPrefix); !ok {
		return "", false
	}
	return name, true
}

// GroupPeerPort is the entry that opens a port to a group.
func GroupPeerPort(proto string, port uint16, group string) PeerPort {
	return PeerPort{Proto: proto, Port: port, From: peerGroupPrefix + group}
}

func (p PeerPort) String() string { return fmt.Sprintf("%s:%d:%s", p.Proto, p.Port, p.From) }

// ParsePeerPorts parses "proto:port:<container name>" entries, e.g.
// "tcp:8080:nodewatch", or "tcp:8080:group:<name>" for every container that
// declares the group in peer_groups. One entry per (port, peer); a name may not be the
// container's own (self): a pod reaches its own ports over its loopback.
func ParsePeerPorts(self string, entries []string) ([]PeerPort, error) {
	if len(entries) > MaxPeerPorts {
		return nil, fmt.Errorf("peer_ports: %d entries, at most %d", len(entries), MaxPeerPorts)
	}
	out := make([]PeerPort, 0, len(entries))
	seen := map[PeerPort]bool{}
	for _, s := range entries {
		parts := strings.SplitN(s, ":", 3)
		if len(parts) != 3 {
			return nil, fmt.Errorf("peer port %q: want proto:port:container", s)
		}
		if parts[0] != "tcp" && parts[0] != "udp" {
			return nil, fmt.Errorf("peer port %q: only tcp and udp are supported", s)
		}
		n, err := strconv.ParseUint(parts[1], 10, 16)
		if err != nil || n == 0 {
			return nil, fmt.Errorf("peer port %q: bad port number", s)
		}
		if parts[2] == "" {
			return nil, fmt.Errorf("peer port %q: no container name", s)
		}
		if g, ok := strings.CutPrefix(parts[2], peerGroupPrefix); ok && !peerGroupName.MatchString(g) {
			return nil, fmt.Errorf("peer port %q: group name must match %s", s, peerGroupName)
		}
		if parts[2] == self {
			return nil, fmt.Errorf("peer port %q: names the container itself (it reaches its own ports over loopback)", s)
		}
		p := PeerPort{Proto: parts[0], Port: uint16(n), From: parts[2]}
		if seen[p] {
			return nil, fmt.Errorf("peer port %q: declared twice", s)
		}
		seen[p] = true
		out = append(out, p)
	}
	return out, nil
}

// ValidatePeerGroups checks a container's peer_groups: the groups it is in, and so the
// peer ports it may reach. Only on the pod network, as peer_ports.
func ValidatePeerGroups(network string, groups []string) error {
	if len(groups) == 0 {
		return nil
	}
	if network != NetworkPod {
		return fmt.Errorf("peer_groups need network %q (peer ports are reached from pods only)", NetworkPod)
	}
	if len(groups) > MaxPeerGroups {
		return fmt.Errorf("peer_groups: %d groups, at most %d", len(groups), MaxPeerGroups)
	}
	seen := map[string]bool{}
	for _, g := range groups {
		if !peerGroupName.MatchString(g) {
			return fmt.Errorf("peer group %q: must match %s", g, peerGroupName)
		}
		if seen[g] {
			return fmt.Errorf("peer group %q: declared twice", g)
		}
		seen[g] = true
	}
	return nil
}

// ExpandPeerGroups replaces the entries of ports that name a group by one for each of
// its members (group -> container names) other than self. The entry itself stays with
// no From: it lets nobody in, but the port is self's also while the group is empty.
func ExpandPeerGroups(self string, ports []PeerPort, members map[string][]string) []PeerPort {
	var out []PeerPort
	for _, p := range ports {
		g, ok := p.Group()
		if !ok {
			out = append(out, p)
			continue
		}
		p.From = ""
		out = append(out, p)
		for _, m := range members[g] {
			if m != self && m != "" {
				p.From = m
				out = append(out, p)
			}
		}
	}
	return out
}

// PeerPortsWithGroups is the peer ports of container self as the datapath takes them.
// ports are its entries that name containers. groupPorts are those that name groups, and
// groupMembers who is in these ("<group>:<container name>"), both from the control plane:
// a node does not know the containers of the others.
func PeerPortsWithGroups(self string, ports, groupPorts, groupMembers []string) ([]PeerPort, error) {
	out, err := ParsePeerPorts(self, ports)
	if err != nil {
		return nil, err
	}
	byGroup, err := ParsePeerPorts(self, groupPorts)
	if err != nil {
		return nil, err
	}
	for _, p := range byGroup {
		if _, ok := p.Group(); !ok {
			return nil, fmt.Errorf("peer group port %q: names no group", p)
		}
	}
	members := map[string][]string{}
	for _, m := range groupMembers {
		g, name, ok := strings.Cut(m, ":")
		if !ok || !peerGroupName.MatchString(g) || name == "" {
			return nil, fmt.Errorf("peer group member %q: want group:container", m)
		}
		members[g] = append(members[g], name)
	}
	return append(out, ExpandPeerGroups(self, byGroup, members)...), nil
}

package workload

import (
	"fmt"
	"strconv"
	"strings"
)

// MaxPeerPorts is how many Spec.PeerPorts entries one container may declare.
const MaxPeerPorts = 64

// PeerPort is one parsed Spec.PeerPorts entry: the container From (another
// pod-network container on the same node, by name) may reach this container's
// Proto Port, dialling the pods' gateway address (podnet.GatewayIP) on that
// port. The datapath (workload/netdp) passes those connections and their
// replies and nothing else between the two pods.
type PeerPort struct {
	Proto string // "tcp" | "udp"
	Port  uint16
	From  string // container name
}

func (p PeerPort) String() string { return fmt.Sprintf("%s:%d:%s", p.Proto, p.Port, p.From) }

// ParsePeerPorts parses "proto:port:<container name>" entries, e.g.
// "tcp:8080:nodewatch". One entry per (port, peer); a name may not be the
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

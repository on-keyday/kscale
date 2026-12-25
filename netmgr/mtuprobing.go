package netmgr

import (
	"fmt"
	"os"
	"strings"
)

// Both are of the network namespace of the thread that opens them, and a new namespace
// starts with the kernel's defaults whatever the host has.
const (
	tcpMTUProbing    = "/proc/sys/net/ipv4/tcp_mtu_probing"
	tcpMTUProbeFloor = "/proc/sys/net/ipv4/tcp_mtu_probe_floor"
)

// EnableTCPMTUProbing lets the TCP connections of the caller's network namespace, IPv4 and
// IPv6, find a path MTU below the interface's without an ICMP error (RFC 4821): one whose
// retransmissions stay unanswered for some seconds (tcp_retries1) goes on with segments of
// tcp_base_mss (1024). The l4lb passes such errors on to the node, but not every one gets
// there (docs/path-mtu.md). Until then a connection behaves as without it.
//
// Every further timeout halves the segments. The kernel stops at 48 bytes, which a client
// that was out of reach for some minutes would be left with, so the floor becomes 512: no
// path in use has a smaller MTU than that needs.
//
// It changes only the kernel's defaults: a tcp_mtu_probing of 2 (always probe) or another
// floor is someone's choice.
func EnableTCPMTUProbing() error {
	for _, s := range []struct{ path, def, want string }{
		{tcpMTUProbeFloor, "48", "512"}, // first: probing is not to run without it
		{tcpMTUProbing, "0", "1"},
	} {
		cur, err := os.ReadFile(s.path)
		if err == nil && strings.TrimSpace(string(cur)) == s.def {
			err = os.WriteFile(s.path, []byte(s.want), 0)
		}
		if err != nil {
			return fmt.Errorf("TCP MTU probing: %w", err)
		}
	}
	return nil
}

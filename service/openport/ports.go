package openport

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	pb "github.com/on-keyday/kscale/protobuf/proto"
)

// ParsePorts converts the resource's "proto:port" strings (e.g. "tcp:80") into the
// southbound PortInfo representation. "icmp:echo" (no port; Port-0 sentinel) permits
// ICMP echo requests to the VIP — the router-side gate for l4lb's vip.icmp_echo.
// Protocols the router client can't render/parse back are rejected here: a synced
// line the ACL parser can't see is never removed and re-added on every sync.
//
// A "@<ip>" suffix ("tcp:8539@203.0.113.5") limits the permit to that one IPv4
// source; without it the permit takes any source. IPv4 only, one host only: the
// router's ACL is IPv4 and the client renders "host <ip>", nothing wider.
//
// This is the ONE parser for the open_port value syntax — both the reconcile loop
// and the Diff action bind through it (a past local copy in Diff drifted and
// rejected icmp:echo).
func ParsePorts(ss []string) ([]*pb.PortInfo, error) {
	out := make([]*pb.PortInfo, 0, len(ss))
	for _, s := range ss {
		spec, srcStr, hasSrc := strings.Cut(s, "@")
		source := ""
		if hasSrc {
			src, err := netip.ParseAddr(srcStr)
			if err != nil || !src.Is4() {
				return nil, fmt.Errorf("bad port %q (source must be one IPv4 address, e.g. tcp:8539@203.0.113.5)", s)
			}
			source = src.String()
		}
		proto, portStr, ok := strings.Cut(spec, ":")
		if !ok || proto == "" {
			return nil, fmt.Errorf("bad port %q (want proto:port, e.g. tcp:80 or icmp:echo)", s)
		}
		switch proto {
		case "icmp":
			if portStr != "echo" {
				return nil, fmt.Errorf("bad port %q (icmp supports only icmp:echo)", s)
			}
			out = append(out, &pb.PortInfo{Protocol: "icmp", Port: 0, Source: source})
		case "tcp", "udp":
			port, err := strconv.ParseUint(portStr, 10, 16)
			if err != nil {
				return nil, fmt.Errorf("bad port %q: %w", s, err)
			}
			// Canonical only: the deny policies compare strings, and "tcp:022"
			// reached the router as eq 22 without ever equalling "tcp:22".
			if port == 0 || strconv.FormatUint(port, 10) != portStr {
				return nil, fmt.Errorf("bad port %q (port must be 1-65535 without leading zeros)", s)
			}
			out = append(out, &pb.PortInfo{Protocol: proto, Port: uint16(port), Source: source})
		default:
			return nil, fmt.Errorf("bad port %q (protocol must be tcp, udp or icmp)", s)
		}
	}
	return out, nil
}

// PolicyPorts is what the open_port gate shows the access policies as
// $env.args.ports (resource.yaml policy_value): each entry parsed by ParsePorts
// and rendered back as its canonical "proto:port" ("icmp:echo"), with any
// "@<ip>" source dropped. A deny list of "tcp:22" therefore refuses "tcp:22" to
// any source and to one host alike. An entry ParsePorts refuses fails the gate.
func PolicyPorts(ss []string) ([]string, error) {
	ports, err := ParsePorts(ss)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(ports))
	for _, p := range ports {
		if p.Protocol == "icmp" {
			out = append(out, "icmp:echo")
			continue
		}
		out = append(out, fmt.Sprintf("%s:%d", p.Protocol, p.Port))
	}
	return out, nil
}

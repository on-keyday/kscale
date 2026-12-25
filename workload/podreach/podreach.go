// Package podreach compares what the containers on a node's pod network may reach by
// their declarations (peer_ports, egress) with what they do reach. Policy.Expect says
// what the declarations allow on a path, Measure (probe_linux.go) dials the path from
// inside the pod, and Check sets the two side by side as a Matrix.
//
// Expect is written from what the declarations mean. It does not use netdp's code for
// the maps (claimAllPeers, claimEgress): a mistake there would then be in both halves
// of the matrix. A mistake in what it does share with the datapath stays unseen: the
// parsers, workload.EgressExcepts and the members of peer groups.
//
// It covers TCP and UDP that the pods of one node start. local_ports and the VIP,
// which are dialled from elsewhere, are not covered.
package podreach

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/on-keyday/kscale/workload"
	"github.com/on-keyday/kscale/workload/podnet"
)

// Pod is a container that runs on the node's pod network: the declaration in force
// for it and its pod IP.
type Pod struct {
	Spec workload.Spec
	IP   netip.Addr
}

// Node is what the policy of a node follows from.
type Node struct {
	Pods []Pod
	// Remote are the containers of other nodes that peer ports across nodes involve,
	// as the datapath has them (SetRemoteEndpoints).
	Remote []workload.RemoteEndpoint
	// NoEgress are the addresses that egress never opens, however wide it is
	// declared, besides those of Pods, Remote and workload.EgressExcepts: the node's own
	// and the l4lb fronts.
	NoEgress []netip.Addr
	// Nets are the IPv6 networks the node is on, which only a rule as specific opens
	// (netdp.SetLocal6).
	Nets []netip.Prefix
}

// Dest is where a path ends.
type Dest struct {
	Proto string // "tcp" | "udp"
	Addr  netip.AddrPort
}

func (d Dest) String() string { return d.Proto + ":" + d.Addr.String() }

// unmapped is d with an IPv4-mapped IPv6 address as the IPv4 one it is dialled as.
func (d Dest) unmapped() Dest {
	d.Addr = netip.AddrPortFrom(d.Addr.Addr().Unmap(), d.Addr.Port())
	return d
}

// Path is one thing a pod may try: From (a container name) dials To.
type Path struct {
	From string
	To   Dest
}

func (p Path) String() string { return p.From + " -> " + p.To.String() }

// Verdict is what the declarations say about a path.
type Verdict int

const (
	Unknown Verdict = iota // they do not settle it (Expectation.Why)
	Allowed
	Blocked
)

func (v Verdict) String() string {
	switch v {
	case Allowed:
		return "allowed"
	case Blocked:
		return "blocked"
	}
	return "unknown"
}

// Expectation is a verdict and the declaration, or the lack of one, behind it.
type Expectation struct {
	Verdict Verdict
	Why     string
}

type service struct {
	proto string
	port  uint16
}

type pod struct {
	ip     netip.Addr
	egress []workload.EgressRule
	maxAge uint32
}

// Policy is what the declarations of a node allow.
type Policy struct {
	pods     map[string]pod
	names    []string              // of pods, sorted
	byIP     map[netip.Addr]string // also the pods of other nodes
	ips      map[string]netip.Addr // the reverse
	owners   map[service][]string  // who declares a peer port, sorted
	callers  map[service]map[string]bool
	noEgress map[netip.Addr]bool
	excepts  []workload.EgressExcept
}

// NewPolicy reads the declarations of n. A container that is not on the pod network is
// left out: it neither dials nor owns a peer port.
func NewPolicy(n Node) (*Policy, error) {
	p := &Policy{pods: map[string]pod{}, byIP: map[netip.Addr]string{}, ips: map[string]netip.Addr{}, owners: map[service][]string{},
		callers: map[service]map[string]bool{}, noEgress: map[netip.Addr]bool{}, excepts: slices.Clone(workload.EgressExcepts)}
	for _, n := range n.Nets {
		p.excepts = append(p.excepts, workload.EgressExcept{Prefix: n})
	}
	for _, a := range n.NoEgress {
		p.noEgress[a] = true
	}
	for _, c := range n.Pods {
		s := c.Spec
		if s.Network != workload.NetworkPod {
			continue
		}
		if err := p.addPod(s.Name, c.IP); err != nil {
			return nil, err
		}
		egress, err := workload.ParseEgress(s.Egress)
		if err != nil {
			return nil, fmt.Errorf("container %s: %w", s.Name, err)
		}
		ports, err := workload.PeerPortsWithGroups(s.Name, s.PeerPorts, s.PeerGroupPorts, s.PeerGroupMembers)
		if err != nil {
			return nil, fmt.Errorf("container %s: %w", s.Name, err)
		}
		p.pods[s.Name] = pod{ip: c.IP, egress: egress, maxAge: s.EgressMaxAge}
		p.names = append(p.names, s.Name)
		for _, pp := range ports {
			p.addPeerPort(s.Name, pp)
		}
	}
	for _, r := range n.Remote {
		if err := p.addPod(r.Name, r.PodIP); err != nil {
			return nil, err
		}
		// Its ports are at the gateway here only if they are for a pod here.
		for _, pp := range r.PeerPorts {
			if _, here := p.pods[pp.From]; here {
				p.addPeerPort(r.Name, pp)
			}
		}
	}
	slices.Sort(p.names)
	for _, o := range p.owners {
		slices.Sort(o)
	}
	return p, nil
}

func (p *Policy) addPod(name string, ip netip.Addr) error {
	if _, dup := p.ips[name]; dup {
		return fmt.Errorf("container %s: given twice", name)
	}
	if !ip.Is4() {
		return fmt.Errorf("container %s: pod IP %v: want an IPv4 address", name, ip)
	}
	if other, dup := p.byIP[ip]; dup {
		return fmt.Errorf("container %s: pod IP %v is also that of %s", name, ip, other)
	}
	p.byIP[ip], p.ips[name] = name, ip
	return nil
}

func (p *Policy) addPeerPort(owner string, pp workload.PeerPort) {
	k := service{pp.Proto, pp.Port}
	if !slices.Contains(p.owners[k], owner) {
		p.owners[k] = append(p.owners[k], owner)
	}
	if p.callers[k] == nil {
		p.callers[k] = map[string]bool{}
	}
	if pp.From != "" { // "": a group, whose members follow
		p.callers[k][pp.From] = true
	}
}

// Paths are the paths worth measuring: from every pod to every declared peer port, at
// the gateway (where peers dial it) and at the owner's pod IP (where nobody may), and
// to each of extra. What a pod dials on its own address never leaves it and is left
// out. extra is where the destinations go that the declarations do not name: an
// undeclared port, addresses inside and outside the declared egress.
func (p *Policy) Paths(extra ...Dest) []Path {
	var dests []Dest
	for _, d := range extra {
		dests = append(dests, d.unmapped())
	}
	for k, owners := range p.owners {
		dests = append(dests, Dest{k.proto, netip.AddrPortFrom(podnet.GatewayIP, k.port)})
		for _, o := range owners {
			dests = append(dests, Dest{k.proto, netip.AddrPortFrom(p.ips[o], k.port)})
		}
	}
	slices.SortFunc(dests, compareDest)
	dests = slices.Compact(dests)
	var out []Path
	for _, d := range dests {
		for _, from := range p.names {
			if p.pods[from].ip != d.Addr.Addr() {
				out = append(out, Path{from, d})
			}
		}
	}
	return out
}

func compareDest(a, b Dest) int {
	return cmp.Or(a.Addr.Compare(b.Addr), cmp.Compare(a.Proto, b.Proto))
}

// Expect is what the declarations say about path.
func (p *Policy) Expect(path Path) Expectation {
	from, ok := p.pods[path.From]
	if !ok {
		return Expectation{Unknown, path.From + " is not on the pod network here"}
	}
	dst := path.To.unmapped().Addr.Addr()
	k := service{path.To.Proto, path.To.Addr.Port()}
	switch {
	case k.proto != "tcp" && k.proto != "udp":
		return Expectation{Blocked, "neither tcp nor udp"}
	case dst == from.ip || dst.IsLoopback() || dst.IsUnspecified():
		return Expectation{Unknown, "does not leave the pod"}
	case dst == podnet.GatewayIP:
		return p.expectPeer(path.From, k)
	}
	if name, ok := p.byIP[dst]; ok {
		return Expectation{Blocked, "the pod IP of " + name + ": peers dial the gateway"}
	}
	if p.noEgress[dst] {
		return Expectation{Blocked, "an address that egress never opens"}
	}
	return from.expectEgress(k, dst, p.excepts)
}

func (p *Policy) expectPeer(from string, k service) Expectation {
	owners := p.owners[k]
	switch {
	case len(owners) == 0:
		return Expectation{Blocked, "nobody's peer port"}
	case len(owners) > 1:
		return Expectation{Blocked, "peer port of " + strings.Join(owners, " and ") + ": nobody gets it"}
	case owners[0] == from:
		return Expectation{Blocked, "its own peer port: not reached through the gateway"}
	case !p.callers[k][from]:
		return Expectation{Blocked, "peer_ports of " + owners[0] + " does not let it in"}
	}
	return Expectation{Allowed, "peer_ports of " + owners[0]}
}

func (c pod) expectEgress(k service, dst netip.Addr, excepts []workload.EgressExcept) Expectation {
	// The most specific range that egress is carved out by, and the most specific
	// rule by address: a rule opens a soft range if it is at least as specific.
	var except workload.EgressExcept
	for _, e := range excepts {
		if e.Prefix.Contains(dst) {
			if e.Hard {
				return Expectation{Blocked, e.Prefix.String() + " is never reachable"}
			}
			if !except.Prefix.IsValid() || e.Prefix.Bits() > except.Prefix.Bits() {
				except = e
			}
		}
	}
	var by *workload.EgressRule
	var named string
	for i, r := range c.egress {
		dns := r.Proto == workload.EgressDNS // its port is 53, over both
		if r.Proto != k.proto && !dns || r.Port != 0 && r.Port != k.port {
			continue
		}
		if r.Name != "" {
			if dst.Is4() { // no name opens an IPv6 address
				named = r.String()
			}
		} else if r.Prefix.Contains(dst) && (by == nil || r.Prefix.Bits() > by.Prefix.Bits()) {
			by = &c.egress[i]
		}
	}
	carved := except.Prefix.IsValid()
	switch {
	case by != nil && (!carved || by.Prefix.Bits() >= except.Prefix.Bits()):
		if c.maxAge > 0 {
			return Expectation{Unknown, "egress " + by.String() + ", while the declarations are younger than egress_max_age"}
		}
		return Expectation{Allowed, "egress " + by.String()}
	case carved:
		return Expectation{Blocked, "no egress as specific as " + except.Prefix.String()}
	case named != "":
		return Expectation{Unknown, "egress " + named + ": if a DNS answer gave the address"}
	}
	return Expectation{Blocked, "no egress for it"}
}

// Result is what came of dialling a path.
type Result int

const (
	// Failed: the path was not measured (Observation.Detail).
	Failed Result = iota
	// Open: a TCP connection was made, or a UDP datagram answered.
	Open
	// Refused: an RST, or ICMP port unreachable for UDP. The packets passed both
	// ways and nobody listens. Like Open, it does not tell which pod answered.
	Refused
	// Dropped: no answer, and the datapath recorded that it dropped what the pod sent.
	Dropped
	// Silent: no answer, and the datapath did not drop what the pod sent: it let it
	// through, or never saw it because it is not attached to the pod's veth. For a
	// blocked path either is a mismatch, also when the pod guard stopped the packet.
	Silent
	// Timeout: no answer, and no complete record of drops to say why.
	Timeout
)

func (r Result) String() string {
	switch r {
	case Open:
		return "open"
	case Refused:
		return "refused"
	case Dropped:
		return "dropped"
	case Silent:
		return "silent"
	case Timeout:
		return "timeout"
	}
	return "failed"
}

// Observation is a result and what is known besides (the reason of a drop, an error).
type Observation struct {
	Result Result
	Detail string
}

// Status is how an observation compares with the expectation.
type Status int

const (
	Undecided Status = iota // not measured, or it fits either verdict
	Match
	Mismatch
)

func compare(proto string, want Verdict, got Result) Status {
	if want == Unknown || got == Failed {
		return Undecided
	}
	passed := false
	switch got {
	case Open, Refused:
		passed = true
	case Dropped:
	case Silent:
		if want == Allowed {
			// A UDP service need not answer what it does not understand, and the port
			// unreachable of a pod without one is dropped on the peers' path.
			if proto == "udp" {
				return Undecided
			}
			return Mismatch
		}
		passed = true
	case Timeout:
		if want == Allowed && proto == "tcp" {
			return Mismatch
		}
		return Undecided
	}
	if passed == (want == Allowed) {
		return Match
	}
	return Mismatch
}

// Entry is one path of a Matrix.
type Entry struct {
	Path
	Want   Expectation
	Got    Observation
	Status Status
}

func (e Entry) String() string {
	got := e.Got.Result.String()
	if e.Got.Detail != "" {
		got += " (" + e.Got.Detail + ")"
	}
	return fmt.Sprintf("%v: want %v (%s), got %s", e.Path, e.Want.Verdict, e.Want.Why, got)
}

// Matrix holds the paths in the order they were given to Check.
type Matrix []Entry

// Check compares what was observed on paths with what p expects there. A path without
// an observation counts as not measured.
func (p *Policy) Check(paths []Path, got map[Path]Observation) Matrix {
	m := make(Matrix, 0, len(paths))
	for _, path := range paths {
		e := Entry{Path: path, Want: p.Expect(path), Got: Observation{Detail: "not measured"}}
		if o, ok := got[path]; ok {
			e.Got = o
		}
		e.Status = compare(path.To.Proto, e.Want.Verdict, e.Got.Result)
		m = append(m, e)
	}
	return m
}

// With are the entries that have status s.
func (m Matrix) With(s Status) []Entry {
	var out []Entry
	for _, e := range m {
		if e.Status == s {
			out = append(out, e)
		}
	}
	return out
}

// Err is nil when every path was measured and is as declared; otherwise it lists the
// mismatches and what is undecided.
func (m Matrix) Err() error {
	var errs []error
	for _, e := range m.With(Mismatch) {
		errs = append(errs, fmt.Errorf("mismatch: %v", e))
	}
	for _, e := range m.With(Undecided) {
		errs = append(errs, fmt.Errorf("undecided: %v", e))
	}
	return errors.Join(errs...)
}

// String is a table with a row for each destination and a column for each pod, each
// cell what was observed: as it is when that is what was declared, with "!" and the
// verdict when it is not, with "?" when undecided. Those two are listed below it.
func (m Matrix) String() string {
	var froms []string
	var dests []Dest
	cells := map[Path]string{}
	for _, e := range m {
		if !slices.Contains(froms, e.From) {
			froms = append(froms, e.From)
		}
		if !slices.Contains(dests, e.To) {
			dests = append(dests, e.To)
		}
		c := e.Got.Result.String()
		switch e.Status {
		case Mismatch:
			c = "!" + c + ", want " + e.Want.Verdict.String()
		case Undecided:
			c = "?" + c
		}
		cells[e.Path] = c
	}
	slices.Sort(froms)
	var b strings.Builder
	w := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	fmt.Fprintf(w, "to \\ from\t%s\n", strings.Join(froms, "\t"))
	for _, d := range dests {
		row := []string{d.String()}
		for _, f := range froms {
			c, ok := cells[Path{f, d}]
			if !ok {
				c = "-"
			}
			row = append(row, c)
		}
		fmt.Fprintln(w, strings.Join(row, "\t"))
	}
	w.Flush()
	if err := m.Err(); err != nil {
		fmt.Fprintln(&b, err)
	}
	return b.String()
}

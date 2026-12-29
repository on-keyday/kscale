package container

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/reconcile"
	"github.com/on-keyday/kscale/workload"
)

// Apply refuses a spec the workload agent would refuse (raw hostPath mounts,
// malformed volumes / ports / network / devices, capabilities outside the
// allowlist, malformed env file or secret references, CPU / memory / process limits below
// their floors, an update deadline out of range, an unknown seccomp or
// user namespace mode, an AppArmor profile that is not kscale's by its name, a user
// that is not a uid, a malformed runtime handler), a DNS server that the container's
// egress does not let it ask, a VIP port of a net_service's connected container on the
// same node (CheckVIPPorts), an image that no image_policy allows (while there is one),
// and a node selector that can pick no
// workload node (checkNode), before it is stored, so the caller gets
// the error instead of a desired entry that silently never converges. The agent
// validates again on its side: this is feedback, not the enforcement point. For the image
// policy it is the enforcement point: the agent does not know the policies.
//
// Limits that add up to more than a node has are not refused but noted in the
// response (capacityNotes).
//
// A selector that picks no workload node declared or connected now is a success with
// apply_warnings too (nodeWarning), as l4_route's is.
//
// A node that was sent the container without part of its egress is a success
// with apply_warnings: the container runs there and reaches less than declared, and an
// error would stop a document at this entry for as long as one node has such an agent.
// A node that was not sent the container at all is an error (withheldError).
func (s *Service) Apply(ctx context.Context, req *pbaccess.ResourceContainerActionApplyArgsDTO) (*pbaccess.ResourceContainerActionApplyResponseDTO, error) {
	spec := workload.Spec{
		Name: req.Name, Image: req.Image, Command: req.Command, Args: req.Args, Env: req.Env,
		Mounts: req.Mounts, Restart: req.Restart, Network: req.Network, Ports: req.Ports, Volumes: req.Volumes,
		Devices: req.Devices, Capabilities: req.Capabilities, EnvFiles: req.EnvFiles, StopTimeout: req.StopTimeout,
		LocalPorts: req.LocalPorts, CPULimitMillicores: req.CpuLimitMillicores, MemoryLimitBytes: req.MemoryLimitBytes,
		SecretEnv: req.SecretEnv, SecretFiles: req.SecretFiles, Egress: req.Egress, PeerPorts: req.PeerPorts, UpdateDeadline: req.UpdateDeadline,
		Seccomp: req.Seccomp, UserNamespace: req.UserNamespace,
		RunAs: req.RunAs, NoNewPrivs: req.NoNewPrivs, ReadonlyRootfs: req.ReadonlyRootfs, IdentityDir: req.IdentityDir,
		DNS: req.Dns, ImagePullSecret: req.ImagePullSecret, EgressMaxAge: req.EgressMaxAge,
		PidsLimit: req.PidsLimit, RuntimeHandler: req.RuntimeHandler, ApparmorProfile: req.ApparmorProfile, DiskLimitBytes: req.DiskLimitBytes,
		DiskLimitAction: req.DiskLimitAction,
	}
	if err := spec.Validate(); err != nil {
		return nil, fmt.Errorf("container %q: %w", req.Name, err)
	}
	if err := workload.ValidatePeerGroups(req.Network, req.PeerGroups); err != nil {
		return nil, fmt.Errorf("container %q: %w", req.Name, err)
	}
	if err := spec.CheckDNSReachable(); err != nil {
		return nil, fmt.Errorf("container %q: %w", req.Name, err)
	}
	// Also if the image is the one already declared: another change to the declaration
	// makes a new container from it. A policy applied between this check and the store
	// does not refuse this declaration; policyDiff then reports it like an older one.
	if s.CheckImage != nil {
		if err := s.CheckImage(req.Image); err != nil {
			return nil, fmt.Errorf("container %q: %w", req.Name, err)
		}
	}
	if err := s.peerPortConflict(req); err != nil {
		return nil, fmt.Errorf("container %q: %w", req.Name, err)
	}
	if err := s.checkPeerCallers(req); err != nil {
		return nil, fmt.Errorf("container %q: %w", req.Name, err)
	}
	if err := checkNode(req.Node); err != nil {
		return nil, fmt.Errorf("container %q: %w", req.Name, err)
	}
	// Like peerPortConflict an up-front error: a connector applied at the same moment can
	// pass its own check too. net_service diff reports the port then.
	if s.CheckVIPPorts != nil {
		next := &pbaccess.ResourceContainerActionGetResponseDTO{Name: req.Name, Node: req.Node, Network: req.Network, Ports: req.Ports}
		if err := s.CheckVIPPorts(next); err != nil {
			return nil, fmt.Errorf("container %q: %w", req.Name, err)
		}
	}
	resp, err := s.store(ctx, req)
	nodeWarning := s.nodeWarning(req.Node)
	if err != nil {
		// Refused, or its push not confirmed: the withheld record may describe
		// an older spec.
		if resp != nil && nodeWarning != "" { // stored: a push that removes it elsewhere failed
			err = fmt.Errorf("%w; %s", err, nodeWarning)
		}
		return resp, withPending(resp, err)
	}
	if nodeWarning != "" {
		resp.ApplyWarnings = append(resp.ApplyWarnings, nodeWarning)
	}
	if s.EgressLeftOut != nil {
		if w := s.EgressLeftOut(req.Name); len(w) > 0 {
			resp.ApplyWarnings = append(resp.ApplyWarnings, fmt.Sprintf("sent to %d node(s) without part of its egress: %s (see container diff)", len(w), strings.Join(w, "; ")))
		}
	}
	if err := s.withheldError(req.Name); err != nil {
		resp.PushedTo = withoutWithheld(resp.PushedTo, s.Withheld(req.Name))
		// A client drops the response of a failed apply, and with it the warnings.
		for _, w := range resp.ApplyWarnings {
			err = fmt.Errorf("%w; %s", err, w)
		}
		return resp, withPending(resp, err)
	}
	resp.CapacityNotes = s.capacityNotes(req.Node)
	return resp, nil
}

// store stores and pushes the declaration, unless a volume it uses is being deleted.
func (s *Service) store(ctx context.Context, req *pbaccess.ResourceContainerActionApplyArgsDTO) (*pbaccess.ResourceContainerActionApplyResponseDTO, error) {
	done, err := s.beginApply(req)
	if err != nil {
		return nil, fmt.Errorf("container %q: %w", req.Name, err)
	}
	defer done()
	return s.Handlers.Apply(ctx, req)
}

// withPending adds to an apply's error the nodes the change is pending on: a
// client drops the response of a failed apply, and with it pending_on.
func withPending(resp *pbaccess.ResourceContainerActionApplyResponseDTO, err error) error {
	if resp == nil || len(resp.PendingOn) == 0 {
		return err
	}
	return fmt.Errorf("%w (also pending on %d node(s) that do not have it yet: %s)", err, len(resp.PendingOn), strings.Join(resp.PendingOn, ", "))
}

// withoutWithheld drops from pushed the nodes withheld ("<node>: <reason>")
// names: their push went through without this container.
func withoutWithheld(pushed, withheld []string) []string {
	skip := map[string]bool{}
	for _, w := range withheld {
		node, _, _ := strings.Cut(w, ": ")
		skip[node] = true
	}
	var out []string
	for _, n := range pushed {
		if !skip[n] {
			out = append(out, n)
		}
	}
	return out
}

// withheldError reports the nodes the push just made left this container out
// of, and why (a spec field the node's agent does not know). The container is
// stored; the error is the feedback that it does not run there. Only this
// container's apply gets it: the nodes' container status stays OK.
func (s *Service) withheldError(name string) error {
	if s.Withheld == nil {
		return nil
	}
	w := s.Withheld(name)
	if len(w) == 0 {
		return nil
	}
	return fmt.Errorf("container %q is stored but not sent to %d node(s): %s", name, len(w), strings.Join(w, "; "))
}

// peerPortConflict refuses a peer port (proto, port) that another container
// which may land on the same node already declares: the datapath gives each
// such port to one container per node, so a second declaration could only
// take the port over (and its callers' connections with it) or be refused
// there. The agent leaves a port contested anyway with no owner, so this is
// the up-front error, not the enforcement point (two concurrent applies can
// both pass it).
func (s *Service) peerPortConflict(req *pbaccess.ResourceContainerActionApplyArgsDTO) error {
	mine, err := workload.ParsePeerPorts(req.Name, req.PeerPorts)
	if err != nil || len(mine) == 0 {
		return err
	}
	for _, other := range s.Desired() {
		if other.Name == req.Name || other.Network != workload.NetworkPod || !nodesMayOverlap(other.Node, req.Node) {
			continue
		}
		theirs, err := workload.ParsePeerPorts(other.Name, other.PeerPorts)
		if err != nil {
			continue
		}
		for _, a := range mine {
			for _, b := range theirs {
				if a.Proto == b.Proto && a.Port == b.Port {
					return fmt.Errorf("peer port %s:%d is already declared by container %q, which may run on the same node (selector %q)", a.Proto, a.Port, other.Name, other.Node)
				}
			}
		}
	}
	return nil
}

// checkPeerCallers refuses a declaration that, by who may call whom, would take away
// what the peer_ports of other containers give now: callersFit, newPortConflict. Like
// peerPortConflict these are up-front errors: two concurrent applies can both pass them.
// Not checked is whether all pairs of a node fit its datapath (docs/peer-groups.md, Limits).
func (s *Service) checkPeerCallers(req *pbaccess.ResourceContainerActionApplyArgsDTO) error {
	if req.Network != workload.NetworkPod {
		return nil
	}
	desired := []*pbaccess.ResourceContainerActionGetResponseDTO{{
		Name: req.Name, Node: req.Node, Network: req.Network, PeerPorts: req.PeerPorts, PeerGroups: req.PeerGroups}}
	var before []*pbaccess.ResourceContainerActionGetResponseDTO
	for _, c := range s.Desired() {
		if c.Network != workload.NetworkPod {
			continue
		}
		before = append(before, c)
		if c.Name != req.Name {
			desired = append(desired, c)
		}
	}
	if err := callersFit(req, desired, reconcile.PeerGroupMembers(desired)); err != nil {
		return err
	}
	return newPortConflict(before, desired)
}

// callersFit refuses more callers of one container than MaxPeerCallers: of the one that
// is applied, or of one that opens a port to a group this one is in.
func callersFit(req *pbaccess.ResourceContainerActionApplyArgsDTO, desired []*pbaccess.ResourceContainerActionGetResponseDTO, members map[string][]string) error {
	for _, c := range desired {
		ports, err := workload.ParsePeerPorts(c.Name, c.PeerPorts)
		if err != nil {
			continue
		}
		affected := c.Name == req.Name
		for _, p := range ports {
			if g, ok := p.Group(); ok && slices.Contains(req.PeerGroups, g) {
				affected = true
			}
		}
		if !affected {
			continue
		}
		callers := map[workload.PeerPort]bool{}
		for _, p := range workload.ExpandPeerGroups(c.Name, ports, members) {
			if p.From != "" {
				callers[p] = true
			}
		}
		if len(callers) > workload.MaxPeerCallers {
			return fmt.Errorf("the peer_ports of container %q would come to %d (port, caller) pairs with the members of their groups, at most %d", c.Name, len(callers), workload.MaxPeerCallers)
		}
	}
	return nil
}

// newPortConflict refuses a second owner of a (proto, port) on a node that the
// declarations before did not have there. All pods of a node dial one address, so a port
// there has one owner: a container of the node, or one of another node that lets a
// container of this node in. With two, the datapath gives it to neither, and the apply
// would cut the callers of a container it has nothing to do with. A conflict that is
// there already is let pass: its containers can still be changed, and it takes one of
// them to end it.
func newPortConflict(before, desired []*pbaccess.ResourceContainerActionGetResponseDTO) error {
	had := portConflicts(before)
	conflicts := portConflicts(desired)
	for _, k := range slices.SortedFunc(maps.Keys(conflicts), portConflict.compare) {
		if _, ok := had[k]; ok {
			continue
		}
		return fmt.Errorf("peer port %s:%s would have two owners on node %q once peer ports work between the nodes, and nobody there could reach either: %s", k.proto, k.port, k.node, conflicts[k])
	}
	return nil
}

// portConflict is a (proto, port) with two owners on a node, a and b in the order of
// their names: wherever the two run, it is the same conflict.
type portConflict struct{ node, proto, port, a, b string }

func (c portConflict) compare(d portConflict) int {
	return cmp.Or(cmp.Compare(c.node, d.node), cmp.Compare(c.proto, d.proto), cmp.Compare(c.port, d.port),
		cmp.Compare(c.a, d.a), cmp.Compare(c.b, d.b))
}

// portConflicts finds the ports with two owners on a node, one of them at least on
// another node (peerPortConflict is about two on the same), and says for each how that
// one comes to have the port there.
// It takes any two nodes as connected: a pod_subnet applied later connects them, and
// nothing would refuse the conflict then.
func portConflicts(desired []*pbaccess.ResourceContainerActionGetResponseDTO) map[portConflict]string {
	members := reconcile.PeerGroupMembers(desired)
	oneNode := map[string]string{} // containers on a single node, the ones peer ports connect across nodes
	for _, c := range desired {
		if !strings.HasSuffix(c.Node, "*") {
			oneNode[c.Name] = nodeLabel(c.Node)
		}
	}
	type nodePort struct{ node, proto, port string }
	callers := map[nodePort]map[string]string{} // owners on other nodes, and whom each lets in
	type ownPort struct{ owner, selector, proto, port string }
	var own []ownPort
	for _, c := range desired {
		ports, err := workload.ParsePeerPorts(c.Name, c.PeerPorts)
		if err != nil {
			continue
		}
		for _, p := range ports {
			port := fmt.Sprint(p.Port)
			own = append(own, ownPort{c.Name, c.Node, p.Proto, port})
			node, ok := oneNode[c.Name]
			if !ok {
				continue
			}
			from, through := []string{p.From}, ""
			if g, ok := p.Group(); ok {
				from, through = members[g], fmt.Sprintf(" through the group %q", g)
			}
			for _, caller := range from {
				if at, ok := oneNode[caller]; ok && at != node {
					k := nodePort{at, p.Proto, port}
					if callers[k] == nil {
						callers[k] = map[string]string{}
					}
					callers[k][c.Name] = fmt.Sprintf("%q in%s", caller, through)
				}
			}
		}
	}
	out := map[portConflict]string{}
	for k, remote := range callers {
		add := func(owner, other string) {
			out[portConflict{k.node, k.proto, k.port, min(owner, other), max(owner, other)}] =
				fmt.Sprintf("container %q lets %s, and container %q has the port there too", owner, remote[owner], other)
		}
		for owner := range remote {
			for other := range remote {
				if owner < other {
					add(owner, other)
				}
			}
			for _, o := range own {
				if o.proto == k.proto && o.port == k.port && o.owner != owner && remote[o.owner] == "" && nodesMayOverlap(o.selector, k.node) {
					add(owner, o.owner)
				}
			}
		}
	}
	return out
}

// nodesMayOverlap reports whether two node selectors can pick the same
// workload node: always when either is a group ("*", "<dp_type>/*"),
// otherwise when they name the same node (full CommonName, "workload/<node>"
// or the bare node label all reduce to the label).
func nodesMayOverlap(a, b string) bool {
	if strings.HasSuffix(a, "*") || strings.HasSuffix(b, "*") {
		return true
	}
	return nodeLabel(a) == nodeLabel(b)
}

func nodeLabel(selector string) string {
	if _, after, ok := strings.Cut(selector, "/"); ok {
		selector = after
	}
	label, _, _ := strings.Cut(selector, ".")
	return label
}

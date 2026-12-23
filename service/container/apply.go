package container

import (
	"context"
	"fmt"
	"strings"

	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/workload"
)

// Apply refuses a spec the workload agent would refuse (raw hostPath mounts,
// malformed volumes / ports / network / devices, capabilities outside the
// allowlist, malformed env file or secret references, CPU / memory limits below
// their floors, an update deadline out of range, an unknown seccomp or
// user namespace mode, a user that is not a uid), a DNS server that the container's
// egress does not let it ask, an image that no image_policy allows (while there is one),
// and a node selector that picks no declared or connected
// workload node (checkNode), before it is stored, so the caller gets
// the error instead of a desired entry that silently never converges. The agent
// validates again on its side: this is feedback, not the enforcement point. For the image
// policy it is the enforcement point: the agent does not know the policies.
//
// Limits that add up to more than a node has are not refused but noted in the
// response (capacityNotes).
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
	}
	if err := spec.Validate(); err != nil {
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
	if err := s.checkNode(req.Node); err != nil {
		return nil, fmt.Errorf("container %q: %w", req.Name, err)
	}
	resp, err := s.store(ctx, req)
	if err != nil {
		// Refused, or its push not confirmed: the withheld record may describe
		// an older spec.
		return resp, withPending(resp, err)
	}
	if err := s.withheldError(req.Name); err != nil {
		resp.PushedTo = withoutWithheld(resp.PushedTo, s.Withheld(req.Name))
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
	return fmt.Errorf("%w (also pending on %d node(s) not connected: %s)", err, len(resp.PendingOn), strings.Join(resp.PendingOn, ", "))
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

package container

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/internal/safe"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
	wkt "github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/reconcile"
	"github.com/on-keyday/kscale/rpc"
	"github.com/on-keyday/kscale/workload"
)

// Service composes the generated container store (Handlers: CRUD + reconcile surface +
// persistence) with the hand-written Diff action, which needs broker access to query the
// southbound workload service. The control plane registers this in place of the bare
// store so ContainerService exposes diff; the inner *Handlers is still used directly for
// the reconcile loop, desired-state persistence, and ConfirmPush.
type Service struct {
	*Handlers
	Broker *dpbroker.Broker
	Logger *slog.Logger
	// Withheld returns "<node>: <reason>" for each node the last container push
	// left the named container out of (reconcile.Status.Withheld). nil = none.
	Withheld func(name string) []string
	// EgressLeftOut is Withheld for the nodes that were sent the container without part of
	// its egress (reconcile.ContainerEgressResource). nil = none.
	EgressLeftOut func(name string) []string
	// Nodes returns the nodes a selector can name: the declared ones
	// (expected_node) and the connected ones, common_name -> dp_type. apply
	// warns of a selector that picks no workload node among them (nodeWarning), and
	// Delivery reports the change's targets among them. nil = no warning, no report.
	Nodes func() map[string]string
	// Reached splits the target nodes of a container change of generation gen
	// into pushed and pending (reconcile.ContainerDeliveries.Split). nil = no report.
	Reached func(gen uint64, targets []string) (pushed, pending []string)
	// CheckImage returns why no image_policy allows an image, nil if one does or there is
	// none (imagepolicy.Handlers.Check). nil = no check.
	CheckImage func(image string) error
	// CheckVIPPorts refuses a declaration (its name, node, network and ports) that would
	// share a VIP port with a container a net_service sends that port to
	// (netservice.RouteSource.CheckContainer). nil = no check.
	CheckVIPPorts func(next *pbaccess.ResourceContainerActionGetResponseDTO) error
	// HostSpec returns what a node last reported of its hardware, nil when it has
	// reported nothing (stats.Cache.HostSpec), and Reserved what of it is declared as
	// not for containers (expectednode.Handlers.Reserved). nil HostSpec = no
	// capacity check, nil Reserved = nothing is reserved.
	HostSpec func(commonName string) *pbstat.HostSpecStat
	Reserved func(commonName string) (memoryBytes, cpuMillicores uint64)

	// applying are the declarations that Apply is storing, and deleting the volumes that
	// DeleteVolume is deleting: each refuses what the other has under way with the same
	// volume (volumes.go). volumeMu guards both, and is not held over a call to a node.
	volumeMu sync.Mutex
	applying map[*pbaccess.ResourceContainerActionApplyArgsDTO]struct{}
	deleting map[volumeOnNode]struct{}
}

var _ pb.ContainerServiceServer = (*Service)(nil)

// Diff reports, per workload node, how the node's ACTUAL CRI container state (queried
// live via WorkloadService.ListContainers, which returns only kscale-managed containers)
// diverges from the DESIRED container set matching that node. Per divergent container it
// emits one line:
//
//	<node> <name>: +missing (desired, not present[; pulling X | ; pull of X failed: E, retry in Ns])
//	<node> <name>: -extra   (kscale-managed but not desired — pending removal)
//	<node> <name>: state=EXITED [(exit 3 Error, restarts=N, restart in Ns)] [image desired=X actual=Y] [(pulling X)]   (present but not RUNNING / image drift / its replacement image still pulling)
//	<node> <name>: limits desired=cpu=500m memory=N pids=N actual=none [(limits: E)]   (running without the declared CPU / memory / process limits)
//	<node> <name>: [image desired=X actual=Y] (update rolled back to the last healthy declaration: R)   (update_deadline passed; also "update not healthy yet, fails in Ns" and "update failed: R")
//	<node> <name>: ... (Container/CreateFailed: M; failed 3 times in 1m0s)   (on any of the above, or alone: a part of the declaration that is not in force, as the agent reports it)
//	<node> <name>: withheld (the node's workload agent does not support F, ...; update the agent)   (not sent: the agent would drop fields the spec uses)
//	<name>: image I is not the same on all nodes: R@sha256:A on <node>, <node>; R@sha256:B on <node>   (one line for all nodes: the tag led to another image; imageDiff)
//	<name> node: no declared (expected-node) or connected workload node matches "N" now; ...   (one line, only of a selector that names a single node; unplaced)
//	<name> image_policy: image I is not allowed by any image_policy; ...   (one line for all nodes, connected or not: most often declared before the policy; policyDiff)
//
// The limits line catches every way a declared limit is not in force: an agent
// that predates limits (it reports none), a runtime that refused the in-place
// update (the agent reports why), one that took a pids limit and did not set it (the
// agent reads that one from the kernel), or one not yet converged.
//
//	<node> <name> disk: Disk/QuotaExceeded: M   (uses more than disk_limit_bytes, or it is not known whether it does; diskEntries)
//
//	<node> <name> egress: nothing is reachable by DNS name: ...   (sent without the names, which the agent would refuse; egressEntries)
//	<node> <name> egress: nothing is reachable over IPv6: ...   (likewise)
//
// The disk has a line of its own, as it can stay for as long as the container is right in
// all else: nodewatch tells a line once. What a container within its limit uses is not here
// but in Get (diskLines) and Volumes.
//
// An empty result means every workload node is in sync with the desired state. Read-only:
// it only queries (ListContainers, Features), never applies — the converge loop is what reconciles.
func (s *Service) Diff(ctx context.Context, _ *pbaccess.ResourceContainerActionDiffArgsDTO) (*pbaccess.ResourceContainerActionDiffResponseDTO, error) {
	return &pbaccess.ResourceContainerActionDiffResponseDTO{Entries: s.diff(ctx, "")}, nil
}

// getDriftTimeout bounds the time get and list wait for the nodes.
const getDriftTimeout = 5 * time.Second

// Get is the declared container and, as drift, Diff's lines about it and
// the peer groups it lets in that nobody is in (emptyGroups), as images what each node made it from, and as disk_usage what it uses there. A node that does not answer in time has a
// line that says so: the declaration is returned either way.
func (s *Service) Get(ctx context.Context, req *pbaccess.ResourceContainerActionGetArgsDTO) (*pbaccess.ResourceContainerActionGetResponseDTO, error) {
	stored, err := s.Handlers.Get(ctx, req)
	if err != nil {
		return nil, err
	}
	got := *stored // the store's own entry is what is pushed and persisted
	ctx, cancel := context.WithTimeout(ctx, getDriftTimeout)
	defer cancel()
	states := s.askNodes(ctx, req.Name, false)
	got.Drift = slices.Concat(diffLines(states), s.unplaced(req.Name), s.policyDiff(req.Name), s.emptyGroups(req.Name))
	got.Images = imageLines(req.Name, states)
	got.DiskUsage = diskLines(req.Name, states)
	return &got, nil
}

// List is the declared containers, each with images as in Get. A node that does
// not answer in time has a line that says so.
func (s *Service) List(ctx context.Context, req *pbaccess.ResourceContainerActionListArgsDTO) (*pbaccess.ResourceContainerActionListResponseDTO, error) {
	stored, err := s.Handlers.List(ctx, req)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, getDriftTimeout)
	defer cancel()
	states := s.askNodes(ctx, "", false)
	resp := &pbaccess.ResourceContainerActionListResponseDTO{Items: make([]*pbaccess.ResourceContainerActionGetResponseDTO, len(stored.Items))}
	for i, item := range stored.Items {
		got := *item // as in Get
		got.Images = imageLines(item.Name, states)
		resp.Items[i] = &got
	}
	return resp, nil
}

// diff is Diff's lines, for the container only (and the nodes it is declared on)
// unless that is "".
func (s *Service) diff(ctx context.Context, only string) []string {
	return slices.Concat(diffLines(s.askNodes(ctx, only, only == "")), s.unplaced(only), s.policyDiff(only))
}

// unplaced is one line for each declared container (with only set, for that one alone) that
// goes to no node now (nodeWarning). For all of them, and so for Diff, which nodewatch
// alerts on, without those declared for every workload node: having none yet is no fault.
func (s *Service) unplaced(only string) []string {
	var lines []string
	for _, item := range s.Handlers.Desired() {
		if only != "" && item.Name != only || only == "" && strings.HasSuffix(item.Node, "*") {
			continue
		}
		if w := s.nodeWarning(item.Node); w != "" {
			lines = append(lines, item.Name+" node: "+w)
		}
	}
	slices.Sort(lines)
	return lines
}

// emptyGroups is one line for each group that a declared container opens peer ports to and
// that no other container is in: a misspelt name, which nothing else shows, or callers that
// are not declared yet. The second is no fault, so Diff, which nodewatch alerts on, has no
// such line.
func (s *Service) emptyGroups(name string) []string {
	desired := s.Handlers.Desired()
	members := reconcile.PeerGroupMembers(desired)
	var lines []string
	for _, item := range desired {
		if item.Name != name {
			continue
		}
		ports, err := workload.ParsePeerPorts(item.Name, item.PeerPorts)
		if err != nil {
			continue
		}
		for _, p := range ports {
			g, ok := p.Group()
			if ok && !slices.ContainsFunc(members[g], func(m string) bool { return m != item.Name }) {
				lines = append(lines, fmt.Sprintf("%s peer_ports: no other container has %q in its peer_groups", item.Name, g))
			}
		}
	}
	slices.Sort(lines)
	return slices.Compact(lines)
}

// policyDiff is one line for each declared container (with only set, for that one alone)
// whose image no image_policy allows: it was declared before the policies became what they
// are, or at the same moment. It runs on, and is made again when it exits or on another node; only its next apply
// is refused.
func (s *Service) policyDiff(only string) []string {
	if s.CheckImage == nil {
		return nil
	}
	var lines []string
	for _, item := range s.Handlers.Desired() {
		if only != "" && item.Name != only {
			continue
		}
		if err := s.CheckImage(item.Image); err != nil {
			lines = append(lines, fmt.Sprintf("%s image_policy: %v; it stays as declared, but its next apply is refused", item.Name, err))
		}
	}
	slices.Sort(lines)
	return lines
}

// diffLines is each node's own lines, then those about the nodes together.
func diffLines(states []nodeState) []string {
	var lines []string
	for _, st := range states {
		if st.err != nil {
			lines = append(lines, fmt.Sprintf("%s: ERROR %v", st.node, st.err))
			continue
		}
		lines = append(lines, nodeDiff(st.node, st.desired, st.reported, st.known)...)
	}
	return append(lines, imageDiff(states)...)
}

// nodeState is what one node is to run and what it says it runs.
type nodeState struct {
	node     string
	arch     string // of its CPU, "" = not known
	desired  map[string]*pbaccess.ResourceContainerActionGetResponseDTO
	reported []*pb.WorkloadServiceContainerStatus
	known    reconcile.ContainerSpecFields // the spec fields its agent knows
	err      error                         // it could not be asked: no reported, no known
}

// askNodes asks the connected workload nodes that containers are declared on; with
// only set, about that container alone, and with idle also those with none.
func (s *Service) askNodes(ctx context.Context, only string, idle bool) []nodeState {
	if s.Broker == nil {
		return nil
	}
	nodes := s.Broker.List("workload")
	states := make([]nodeState, len(nodes))
	var wg sync.WaitGroup
	for i, p := range nodes { // at once: a slow node must not use up the others' time
		states[i] = nodeState{node: p.CommonName(), desired: s.desiredOn(p, only)}
		if !idle && len(states[i].desired) == 0 {
			continue
		}
		if s.HostSpec != nil {
			if spec := s.HostSpec(p.CommonName()); spec != nil {
				states[i].arch = spec.Arch
			}
		}
		wg.Add(1)
		safe.Go(s.Logger, "container-diff", func() {
			defer wg.Done()
			states[i].err = errors.New("not compared") // if ask panics
			states[i].reported, states[i].known, states[i].err = s.ask(ctx, p, only)
		})
	}
	wg.Wait()
	return slices.DeleteFunc(states, func(st nodeState) bool { return !idle && len(st.desired) == 0 })
}

// desiredOn is the containers declared on a node, by the same specificity match
// reconcile uses to push; with only set, that one alone.
func (s *Service) desiredOn(p *peer.Peer, only string) map[string]*pbaccess.ResourceContainerActionGetResponseDTO {
	desired := map[string]*pbaccess.ResourceContainerActionGetResponseDTO{}
	for _, item := range s.Handlers.Desired() {
		if (only == "" || item.Name == only) && s.Broker.MatchSpecificity(item.Node, "workload", p) > 0 {
			desired[item.Name] = item
		}
	}
	return desired
}

// ask asks one node, for askNodes.
func (s *Service) ask(ctx context.Context, p *peer.Peer, only string) ([]*pb.WorkloadServiceContainerStatus, reconcile.ContainerSpecFields, error) {
	c := pb.NewWorkloadServiceClient(rpc.NewTrsfStreamSource(p.Streams(), s.Logger))
	resp, err := c.ListContainers(ctx, &wkt.Empty{})
	if err != nil {
		return nil, nil, err
	}
	// The same check the push makes: a container that uses a spec field this
	// node's agent does not know is not sent to it.
	known, err := reconcile.NodeContainerSpecFields(ctx, c)
	if err != nil {
		return nil, nil, err
	}
	reported := resp.Containers
	if only != "" {
		reported = slices.DeleteFunc(reported, func(a *pb.WorkloadServiceContainerStatus) bool { return a.Name != only })
	}
	return reported, known, nil
}

// nodeDiff is Diff for one node: its desired set, the containers its agent
// reports, and the spec fields that agent knows.
func nodeDiff(node string, desired map[string]*pbaccess.ResourceContainerActionGetResponseDTO, reported []*pb.WorkloadServiceContainerStatus, known reconcile.ContainerSpecFields) []string {
	var entries []string
	actual := map[string]*pb.WorkloadServiceContainerStatus{}
	for _, a := range reported {
		actual[a.Name] = a
	}
	for _, name := range unionSortedNames(desired, actual) {
		d, wantIt := desired[name]
		a, haveIt := actual[name]
		if wantIt {
			if reason, withheld := reconcile.ContainerWithheld(reconcile.ContainerSpecOf(d, nil), known); withheld {
				entries = append(entries, fmt.Sprintf("%s %s: withheld (%s)", node, name, reason))
				continue
			}
		}
		switch {
		case wantIt && (!haveIt || a.ContainerId == ""):
			// No container yet; an entry without one only reports a pending pull.
			reason := "desired, not present"
			if haveIt && a.PullState != "" {
				reason += "; " + pullNote(a)
			}
			if haveIt {
				if n := updateNote(a); n != "" {
					reason += "; " + n
				}
				for _, n := range problemNotes(a) {
					reason += "; " + n
				}
			}
			entries = append(entries, fmt.Sprintf("%s %s: +missing (%s)", node, name, reason))
			entries = append(entries, diskEntries(node, d, a, known)...)
			entries = append(entries, egressEntries(node, d, a, known)...)
		case !wantIt && haveIt:
			reason := "present, not desired"
			for _, n := range problemNotes(a) {
				reason += "; " + n
			}
			entries = append(entries, fmt.Sprintf("%s %s: -extra (%s)", node, name, reason))
		default: // present in both — check running + image drift
			var notes []string
			if a.State != "RUNNING" {
				notes = append(notes, "state="+a.State)
				if n := exitNote(a); n != "" {
					notes = append(notes, "("+n+")")
				}
			}
			if d.Image != a.Image {
				notes = append(notes, fmt.Sprintf("image desired=%s actual=%s", d.Image, a.Image))
			}
			if a.PullState != "" {
				notes = append(notes, "("+pullNote(a)+")")
			}
			if n := updateNote(a); n != "" {
				notes = append(notes, "("+n+")")
			}
			if a.State == "RUNNING" {
				notes = append(notes, limitsNotes(d, a)...)
			}
			for _, n := range problemNotes(a) {
				notes = append(notes, "("+n+")")
			}
			if len(notes) > 0 {
				entries = append(entries, fmt.Sprintf("%s %s: %s", node, name, strings.Join(notes, " ")))
			}
			entries = append(entries, diskEntries(node, d, a, known)...)
			entries = append(entries, egressEntries(node, d, a, known)...)
		}
	}
	return entries
}

// egressEntries is Diff's lines about the DNS names and the IPv6 destinations in the
// egress of a container declared as d, when its node (which reports a; nil = nothing) was
// sent it without them (reconcile.ContainerWithheld).
func egressEntries(node string, d *pbaccess.ResourceContainerActionGetResponseDTO, a *pb.WorkloadServiceContainerStatus, known reconcile.ContainerSpecFields) []string {
	if a == nil {
		return nil
	}
	missing := map[string]string{reconcile.NoEgressNames: "by DNS name", reconcile.NoEgressIPv6: "over IPv6"}
	var out []string
	for _, why := range reconcile.EgressLeftOut(d.Egress, known) {
		out = append(out, fmt.Sprintf("%s %s egress: nothing is reachable %s: %s", node, d.Name, missing[why], why))
	}
	return out
}

// limitsNotes compares a running container's declared limits with those its
// node reports in force. Only running containers: the agent applies limits to
// those, and a stopped one is already reported by its state.
func limitsNotes(d *pbaccess.ResourceContainerActionGetResponseDTO, a *pb.WorkloadServiceContainerStatus) []string {
	want := workload.LimitsOf(d.CpuLimitMillicores, d.MemoryLimitBytes, d.PidsLimit)
	// The agent reports limits normalized (no limit = 0); one that predates
	// limits reports all 0.
	have := workload.Limits{CPUQuota: a.CpuQuota, CPUPeriod: a.CpuPeriod, Memory: a.MemoryLimitBytes, Pids: a.PidsLimit}
	var notes []string
	if want != have {
		notes = append(notes, fmt.Sprintf("limits desired=%s actual=%s", want, have))
	}
	if a.LimitsError != "" {
		notes = append(notes, "(limits: "+a.LimitsError+")")
	}
	return notes
}

// pullNote renders a pending background image pull: "pulling X", or "pull of X
// failed: <err>, retry in Ns".
func pullNote(a *pb.WorkloadServiceContainerStatus) string {
	if a.PullState != "FAILED" {
		return "pulling " + a.PullImage
	}
	note := fmt.Sprintf("pull of %s failed: %s", a.PullImage, a.PullError)
	if a.PullRetryAtUnixMs > 0 {
		in := max(time.Until(time.UnixMilli(a.PullRetryAtUnixMs)), 0).Round(time.Second)
		note += fmt.Sprintf(", retry in %s", in)
	}
	return note
}

// problemNotes renders the parts of the declaration the node reports as not in
// force: "Container/CreateFailed: <message>; failed 3 times in 1m0s". One whose
// message the update's note already has is left out, and so is the disk.
func problemNotes(a *pb.WorkloadServiceContainerStatus) []string {
	update := updateNote(a)
	var notes []string
	for _, p := range a.Problems {
		if p.Area == workload.AreaDisk {
			continue // diskEntries
		}
		if p.Message != "" && strings.Contains(update, p.Message) {
			continue
		}
		n := fmt.Sprintf("%s/%s: %s", p.Area, p.Reason, p.Message)
		if p.Failures > 1 {
			over := max(time.Since(time.UnixMilli(p.SinceUnixMs)), 0).Round(time.Second)
			n += fmt.Sprintf("; failed %d times in %s", p.Failures, over)
		}
		notes = append(notes, n)
	}
	return notes
}

// updateNote renders the state of an update under update_deadline; empty when
// there is none or it is healthy.
func updateNote(a *pb.WorkloadServiceContainerStatus) string {
	switch a.UpdateState {
	case "":
		return ""
	case workload.UpdatePending:
		if a.UpdateDeadlineUnixMs == 0 {
			return "update " + a.UpdateReason
		}
		in := max(time.Until(time.UnixMilli(a.UpdateDeadlineUnixMs)), 0).Round(time.Second)
		return fmt.Sprintf("update not healthy yet, fails in %s", in)
	case workload.UpdateRolledBack:
		return "update rolled back to the last healthy declaration: " + a.UpdateReason
	default:
		return "update " + strings.ToLower(a.UpdateState) + ": " + a.UpdateReason
	}
}

// exitNote renders a stopped container's last exit and crash-loop state:
// "exit 3 Error, restarts=2, restart in 37s". Empty when the node reports none
// (an agent that predates them, or a container that never ran).
func exitNote(a *pb.WorkloadServiceContainerStatus) string {
	var parts []string
	if a.LastFinishedAtUnixMs > 0 {
		e := fmt.Sprintf("exit %d", a.LastExitCode)
		if a.LastExitReason != "" {
			e += " " + a.LastExitReason
		}
		parts = append(parts, e)
	}
	if a.RestartCount > 0 {
		parts = append(parts, fmt.Sprintf("restarts=%d", a.RestartCount))
	}
	if a.RestartAtUnixMs > 0 {
		in := max(time.Until(time.UnixMilli(a.RestartAtUnixMs)), 0).Round(time.Second)
		parts = append(parts, fmt.Sprintf("restart in %s", in))
	}
	return strings.Join(parts, ", ")
}

// unionSortedNames returns the sorted union of keys across the desired and actual maps,
// so Diff output is deterministic.
func unionSortedNames(desired map[string]*pbaccess.ResourceContainerActionGetResponseDTO, actual map[string]*pb.WorkloadServiceContainerStatus) []string {
	set := map[string]struct{}{}
	for n := range desired {
		set[n] = struct{}{}
	}
	for n := range actual {
		set[n] = struct{}{}
	}
	names := make([]string, 0, len(set))
	for n := range set {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

package container

import (
	"context"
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
	// Nodes returns the nodes a selector can name: the declared ones
	// (expected_node) and the connected ones, common_name -> dp_type. apply
	// refuses a selector that picks no workload node among them (checkNode), and
	// Delivery reports the change's targets among them. nil = no check, no report.
	Nodes func() map[string]string
	// Reached splits the target nodes of a container change of generation gen
	// into pushed and pending (reconcile.Status.Delivery for "container"), and
	// marks the pending ones in the reconcile status. nil = no report.
	Reached func(gen uint64, targets []string) (pushed, pending []string)
	// HostSpec returns what a node last reported of its hardware, nil when it has
	// reported nothing (stats.Cache.HostSpec), and Reserved what of it is declared as
	// not for containers (expectednode.Handlers.Reserved). nil HostSpec = no
	// capacity check, nil Reserved = nothing is reserved.
	HostSpec func(commonName string) *pbstat.HostSpecStat
	Reserved func(commonName string) (memoryBytes, cpuMillicores uint64)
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
//	<node> <name>: limits desired=cpu=500m memory=N actual=none [(limits: E)]   (running without the declared CPU / memory limits)
//	<node> <name>: [image desired=X actual=Y] (update rolled back to the last healthy declaration: R)   (update_deadline passed; also "update not healthy yet, fails in Ns" and "update failed: R")
//	<node> <name>: ... (Container/CreateFailed: M; failed 3 times in 1m0s)   (on any of the above, or alone: a part of the declaration that is not in force, as the agent reports it)
//	<node> <name>: withheld (the node's workload agent does not support F, ...; update the agent)   (not sent: the agent would drop fields the spec uses)
//
// The limits line catches every way a declared limit is not in force: an agent
// that predates limits (it reports none), a runtime that refused the in-place
// update (the agent reports why), or one not yet converged.
//
// An empty result means every workload node is in sync with the desired state. Read-only:
// it only queries (ListContainers, Features), never applies — the converge loop is what reconciles.
func (s *Service) Diff(ctx context.Context, _ *pbaccess.ResourceContainerActionDiffArgsDTO) (*pbaccess.ResourceContainerActionDiffResponseDTO, error) {
	return &pbaccess.ResourceContainerActionDiffResponseDTO{Entries: s.diff(ctx, "")}, nil
}

// getDriftTimeout bounds the time get waits for the nodes.
const getDriftTimeout = 5 * time.Second

// Get is the declared container and, as drift, Diff's lines about it. A node
// that does not answer in time has a line that says so: the declaration is
// returned either way.
func (s *Service) Get(ctx context.Context, req *pbaccess.ResourceContainerActionGetArgsDTO) (*pbaccess.ResourceContainerActionGetResponseDTO, error) {
	stored, err := s.Handlers.Get(ctx, req)
	if err != nil {
		return nil, err
	}
	got := *stored // the store's own entry is what is pushed and persisted
	ctx, cancel := context.WithTimeout(ctx, getDriftTimeout)
	defer cancel()
	got.Drift = s.diff(ctx, req.Name)
	return &got, nil
}

// diff is Diff's lines, for the container only (and the nodes it is declared on)
// unless that is "".
func (s *Service) diff(ctx context.Context, only string) []string {
	if s.Broker == nil {
		return nil
	}
	nodes := s.Broker.List("workload")
	lines := make([][]string, len(nodes))
	var wg sync.WaitGroup
	for i, p := range nodes { // at once: a slow node must not use up the others' time
		wg.Add(1)
		safe.Go(s.Logger, "container-diff", func() {
			defer wg.Done()
			lines[i] = []string{p.CommonName() + ": ERROR not compared"} // if diffNode panics
			lines[i] = s.diffNode(ctx, p, only)
		})
	}
	wg.Wait()
	return slices.Concat(lines...)
}

// diffNode asks one node, for diff.
func (s *Service) diffNode(ctx context.Context, p *peer.Peer, only string) []string {
	node := p.CommonName()

	// Desired set for this node — same specificity match reconcile uses to push.
	desired := map[string]*pbaccess.ResourceContainerActionGetResponseDTO{}
	for _, item := range s.Handlers.Desired() {
		if (only == "" || item.Name == only) && s.Broker.MatchSpecificity(item.Node, "workload", p) > 0 {
			desired[item.Name] = item
		}
	}
	if only != "" && len(desired) == 0 {
		return nil
	}

	// Actual CRI state reported by the node.
	c := pb.NewWorkloadServiceClient(rpc.NewTrsfStreamSource(p.Streams(), s.Logger))
	resp, err := c.ListContainers(ctx, &wkt.Empty{})
	if err != nil {
		return []string{fmt.Sprintf("%s: ERROR %v", node, err)}
	}
	// The same check the push makes: a container that uses a spec field this
	// node's agent does not know is not sent to it.
	known, err := reconcile.NodeContainerSpecFields(ctx, c)
	if err != nil {
		return []string{fmt.Sprintf("%s: ERROR %v", node, err)}
	}
	reported := resp.Containers
	if only != "" {
		reported = slices.DeleteFunc(reported, func(a *pb.WorkloadServiceContainerStatus) bool { return a.Name != only })
	}
	return nodeDiff(node, desired, reported, known)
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
			if reason, withheld := reconcile.ContainerWithheld(reconcile.ContainerSpecOf(d), known); withheld {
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
		}
	}
	return entries
}

// limitsNotes compares a running container's declared limits with those its
// node reports in force. Only running containers: the agent applies limits to
// those, and a stopped one is already reported by its state.
func limitsNotes(d *pbaccess.ResourceContainerActionGetResponseDTO, a *pb.WorkloadServiceContainerStatus) []string {
	want := workload.LimitsOf(d.CpuLimitMillicores, d.MemoryLimitBytes)
	// The agent reports limits normalized (no limit = 0); one that predates
	// limits reports all 0.
	have := workload.Limits{CPUQuota: a.CpuQuota, CPUPeriod: a.CpuPeriod, Memory: a.MemoryLimitBytes}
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
// message the update's note already has is left out.
func problemNotes(a *pb.WorkloadServiceContainerStatus) []string {
	update := updateNote(a)
	var notes []string
	for _, p := range a.Problems {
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

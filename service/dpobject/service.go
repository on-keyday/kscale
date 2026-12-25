package dpobject

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/internal/safe"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/reconcile"
	"github.com/on-keyday/kscale/rpc"
	framewire "github.com/on-keyday/kscale/rpc/wire"
)

// nodeTimeout bounds the wait for one node's answer: a set on trial may have cut it off.
const nodeTimeout = 10 * time.Second

// Service adds to the generated store the actions about sets on trial (confirm_within).
// The control plane registers it in place of the bare store; the inner *Handlers is still
// used directly by the reconcile loop, persistence and ConfirmPush.
type Service struct {
	*Handlers
	// Trials is the record the reconcile loop reads: what is confirmed is no longer
	// pushed on trial.
	Trials *reconcile.DpObjectTrials
	Nodes  func() []Node
	// PushError reports the last failed pushes (reconcile status).
	PushError func() error
	Logger    *slog.Logger
}

// Node is a connected dataplane node.
type Node struct {
	CommonName, DpType string
	Client             TrialClient
}

// TrialClient is the part of a node's DataplaneService that is about trials.
type TrialClient interface {
	ConfirmObject(context.Context, *pb.DataplaneServiceConfirmObjectRequest) (*wkt.Empty, error)
	ObjectTrials(context.Context, *wkt.Empty) (*pb.DataplaneServiceObjectTrialsResponse, error)
}

var _ pb.DpObjectServiceServer = (*Service)(nil)

// ConnectedNodes is Service.Nodes for the nodes connected to broker.
func ConnectedNodes(broker *dpbroker.Broker, logger *slog.Logger) func() []Node {
	return func() []Node {
		var out []Node
		broker.ForEachNode(func(dpType string, p *peer.Peer) {
			out = append(out, Node{p.CommonName(), dpType, pb.NewDataplaneServiceClient(rpc.NewTrsfStreamSource(p.Streams(), logger))})
		})
		return out
	}
}

// Confirm keeps the entry's set on the nodes that req.Node picks, among the connected ones
// where the entry is in force. req.Revision names the attempt the caller checked: an entry
// applied again since is on another trial, which nobody checked.
//
// If a node does not confirm (its trial is over, or it does not answer), the error names
// it and those that did: a client drops the response of a failed call.
func (s *Service) Confirm(ctx context.Context, req *pbaccess.ResourceDpObjectActionConfirmArgsDTO) (*pbaccess.ResourceDpObjectActionConfirmResponseDTO, error) {
	items := s.Desired()
	var item *pbaccess.ResourceDpObjectActionGetResponseDTO
	for _, it := range items {
		if it.Name == req.Name {
			item = it
		}
	}
	switch {
	case item == nil:
		return nil, fmt.Errorf("dp_object %q is not declared", req.Name)
	case item.ConfirmWithin == 0:
		return nil, fmt.Errorf("dp_object %q has no confirm_within: it is not on trial", req.Name)
	case item.Revision != req.Revision:
		return nil, fmt.Errorf("dp_object %q is at revision %d, not %d: confirm the revision that was checked", req.Name, item.Revision, req.Revision)
	}
	var nodes []Node
	for _, n := range s.Nodes() {
		if dpbroker.MatchSelector(req.Node, n.DpType, n.CommonName) > 0 && reconcile.DpObjectsOn(items, n.DpType, n.CommonName)[item.Slot] == item {
			nodes = append(nodes, n)
		}
	}
	if len(nodes) == 0 {
		return nil, fmt.Errorf("dp_object %q is in force on no connected node that %q picks", req.Name, req.Node)
	}
	id := reconcile.DpObjectTrialID(item)
	errs := s.each(ctx, nodes, func(ctx context.Context, _ int, n Node) error {
		_, err := n.Client.ConfirmObject(ctx, &pb.DataplaneServiceConfirmObjectRequest{Slot: item.Slot, TrialId: id})
		if err == nil {
			s.Trials.Confirmed(n.CommonName, item.Slot, id)
		}
		return err
	})
	resp := &pbaccess.ResourceDpObjectActionConfirmResponseDTO{}
	var failed []string
	for i, n := range nodes {
		if errs[i] != nil {
			failed = append(failed, fmt.Sprintf("%s: %v", n.CommonName, errs[i]))
		} else {
			resp.Confirmed = append(resp.Confirmed, n.CommonName)
		}
	}
	sort.Strings(resp.Confirmed)
	if len(failed) > 0 {
		sort.Strings(failed)
		return resp, fmt.Errorf("dp_object %q: not confirmed on %d node(s): %s (confirmed on %d: %s)", req.Name,
			len(failed), strings.Join(failed, "; "), len(resp.Confirmed), strings.Join(resp.Confirmed, ", "))
	}
	return resp, nil
}

// Diff asks the connected nodes about the entries with confirm_within that are in force on
// them. One line for each that is not confirmed there, and for the failed pushes:
//
//	<node> <slot> <entry>: on trial until <time> unless confirmed (revision <n>)
//	<node> <slot> <entry>: not confirmed by <time>: the node went back to what it ran before (revision <n>)
//	<node> <slot> <entry>: not confirmed by <time>, and going back fails: <why> (revision <n>)
//	<node> <slot> <entry>: not on trial there: the set was not loaded, or the agent restarted (revision <n>)
//	<node>: no trials: its agent does not support them, and gets no dp_object push
//	<node>: ERROR <why>
//	push: <error>
//
// Read-only.
func (s *Service) Diff(ctx context.Context, _ *pbaccess.ResourceDpObjectActionDiffArgsDTO) (*pbaccess.ResourceDpObjectActionDiffResponseDTO, error) {
	items := s.Desired()
	var nodes []Node
	var onTrial []map[string]*pbaccess.ResourceDpObjectActionGetResponseDTO
	for _, n := range s.Nodes() {
		sel := reconcile.DpObjectsOn(items, n.DpType, n.CommonName)
		for slot, item := range sel {
			if item.ConfirmWithin == 0 {
				delete(sel, slot)
			}
		}
		if len(sel) > 0 {
			nodes, onTrial = append(nodes, n), append(onTrial, sel)
		}
	}
	lines := make([][]string, len(nodes))
	errs := s.each(ctx, nodes, func(ctx context.Context, i int, n Node) error {
		resp, err := n.Client.ObjectTrials(ctx, &wkt.Empty{})
		if err == nil {
			lines[i] = trialLines(n.CommonName, onTrial[i], resp.Trials)
		}
		return err
	})
	var entries []string
	for i, n := range nodes {
		var rpcErr *rpc.RPCError
		switch err := errs[i]; {
		case errors.As(err, &rpcErr) && rpcErr.Status == framewire.RPCStatus_Unimplemented:
			entries = append(entries, n.CommonName+": no trials: its agent does not support them, and gets no dp_object push")
		case err != nil:
			entries = append(entries, fmt.Sprintf("%s: ERROR %v", n.CommonName, err))
		}
		entries = append(entries, lines[i]...)
	}
	sort.Strings(entries)
	if s.PushError != nil {
		if err := s.PushError(); err != nil {
			entries = append(entries, fmt.Sprintf("push: %v", err))
		}
	}
	return &pbaccess.ResourceDpObjectActionDiffResponseDTO{Entries: entries}, nil
}

// trialLines is Diff's lines about one node: the entries on trial there, by slot, and what
// the node says of its trials.
func trialLines(node string, onTrial map[string]*pbaccess.ResourceDpObjectActionGetResponseDTO, trials []*pb.ObjectTrialStatus) []string {
	reported := map[string]*pb.ObjectTrialStatus{}
	for _, t := range trials {
		reported[t.Slot] = t
	}
	var out []string
	for slot, item := range onTrial {
		var what string
		t := reported[slot]
		if t == nil || t.Id != reconcile.DpObjectTrialID(item) {
			t = &pb.ObjectTrialStatus{}
		}
		by := t.Deadline.UTC().Format(time.RFC3339)
		switch t.State {
		case "confirmed":
			continue
		case "pending":
			what = "on trial until " + by + " unless confirmed"
		case "reverted":
			what = "not confirmed by " + by + ": the node went back to what it ran before"
		case "revert_failed":
			what = "not confirmed by " + by + ", and going back fails: " + t.Error
		default:
			what = "not on trial there: the set was not loaded, or the agent restarted"
		}
		out = append(out, fmt.Sprintf("%s %s %s: %s (revision %d)", node, slot, item.Name, what, item.Revision))
	}
	return out
}

// each calls f for all nodes at once, each for nodeTimeout at most, and returns their errors.
func (s *Service) each(ctx context.Context, nodes []Node, f func(ctx context.Context, i int, n Node) error) []error {
	errs := make([]error, len(nodes))
	var wg sync.WaitGroup
	for i, n := range nodes {
		errs[i] = errors.New("no answer") // if f panics
		wg.Add(1)
		safe.Go(s.Logger, "dp-object-trials", func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(ctx, nodeTimeout)
			defer cancel()
			errs[i] = f(ctx, i, n)
		})
	}
	wg.Wait()
	return errs
}

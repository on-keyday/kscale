package dpobject

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/reconcile"
	"github.com/on-keyday/kscale/rpc"
	framewire "github.com/on-keyday/kscale/rpc/wire"
)

type fakeNode struct {
	confirmed []string // "<slot> <id>"
	trials    []*pb.ObjectTrialStatus
	err       error
}

func (n *fakeNode) ConfirmObject(_ context.Context, req *pb.DataplaneServiceConfirmObjectRequest) (*wkt.Empty, error) {
	if n.err != nil {
		return nil, n.err
	}
	n.confirmed = append(n.confirmed, req.Slot+" "+req.TrialId)
	return &wkt.Empty{}, nil
}

func (n *fakeNode) ObjectTrials(context.Context, *wkt.Empty) (*pb.DataplaneServiceObjectTrialsResponse, error) {
	return &pb.DataplaneServiceObjectTrialsResponse{Trials: n.trials}, n.err
}

func cn(label string) string { return label + ".workload.dp.system.kscale.local" }

// newService has nodes w1, w2 and w3; w3 has an entry of its own for the slot.
func newService(t *testing.T) (s *Service, rev uint64, nodes map[string]*fakeNode) {
	t.Helper()
	nodes = map[string]*fakeNode{"w1": {}, "w2": {}, "w3": {}}
	s = &Service{Handlers: New(), Trials: reconcile.NewDpObjectTrials(), Logger: slog.New(slog.DiscardHandler)}
	s.Nodes = func() []Node {
		var out []Node
		for label, n := range nodes {
			out = append(out, Node{cn(label), "workload", n})
		}
		return out
	}
	resp, err := s.Apply(t.Context(), &pbaccess.ResourceDpObjectActionApplyArgsDTO{Name: "netdp", Node: "*", Slot: "netdp", Files: []string{"main=n.o"}, ConfirmWithin: 60})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Apply(t.Context(), &pbaccess.ResourceDpObjectActionApplyArgsDTO{Name: "own", Node: "w3", Slot: "netdp", Files: []string{"main=o.o"}}); err != nil {
		t.Fatal(err)
	}
	return s, resp.Revision, nodes
}

func (s *Service) confirm(t *testing.T, name, node string, rev uint64) ([]string, error) {
	t.Helper()
	resp, err := s.Confirm(t.Context(), &pbaccess.ResourceDpObjectActionConfirmArgsDTO{Name: name, Node: node, Revision: rev})
	if resp == nil {
		return nil, err
	}
	return resp.Confirmed, err
}

func trialID(t *testing.T, s *Service) string {
	t.Helper()
	for _, it := range s.Desired() {
		if it.Name == "netdp" {
			return reconcile.DpObjectTrialID(it)
		}
	}
	t.Fatal("no entry")
	return ""
}

func TestConfirmReachesTheNodesPicked(t *testing.T) {
	s, rev, nodes := newService(t)
	got, err := s.confirm(t, "netdp", "w1", rev)
	if err != nil || !slices.Equal(got, []string{cn("w1")}) {
		t.Fatalf("confirmed %v, %v, want w1", got, err)
	}
	if want := []string{"netdp " + trialID(t, s)}; !slices.Equal(nodes["w1"].confirmed, want) || nodes["w2"].confirmed != nil {
		t.Fatalf("w1 was asked %v, w2 %v, want only w1 %v", nodes["w1"].confirmed, nodes["w2"].confirmed, want)
	}
	// Not w3, where another entry has the slot.
	if got, err := s.confirm(t, "netdp", "*", rev); err != nil || !slices.Equal(got, []string{cn("w1"), cn("w2")}) {
		t.Fatalf("confirmed %v, %v, want w1 and w2", got, err)
	}
	if nodes["w3"].confirmed != nil {
		t.Fatalf("w3 was asked %v", nodes["w3"].confirmed)
	}
}

func TestConfirmRefusals(t *testing.T) {
	s, rev, nodes := newService(t)
	for _, c := range []struct {
		name, node string
		rev        uint64
		want       string
	}{
		{"other", "*", rev, "not declared"},
		{"own", "*", rev, "no confirm_within"},
		{"netdp", "*", rev - 1, "at revision"},
		{"netdp", "*", 0, "at revision"},
		{"netdp", "w3", rev, "no connected node"},
		{"netdp", "", rev, "no connected node"},
	} {
		if _, err := s.confirm(t, c.name, c.node, c.rev); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("confirm %s on %q at %d: %v, want %q", c.name, c.node, c.rev, err, c.want)
		}
	}
	for label, n := range nodes {
		if n.confirmed != nil {
			t.Errorf("%s was asked %v", label, n.confirmed)
		}
	}
}

func TestConfirmNamesTheNodesThatDidNot(t *testing.T) {
	s, rev, nodes := newService(t)
	nodes["w2"].err = errors.New("past its deadline")
	got, err := s.confirm(t, "netdp", "*", rev)
	if err == nil || !strings.Contains(err.Error(), cn("w2")+": past its deadline") || !strings.Contains(err.Error(), "confirmed on 1: "+cn("w1")) {
		t.Fatalf("err = %v, want both nodes named", err)
	}
	if !slices.Equal(got, []string{cn("w1")}) {
		t.Fatalf("confirmed %v, want w1", got)
	}
}

func TestDiffShowsTheTrials(t *testing.T) {
	s, _, nodes := newService(t)
	id, by := trialID(t, s), time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	diff := func() string {
		t.Helper()
		resp, err := s.Diff(t.Context(), &pbaccess.ResourceDpObjectActionDiffArgsDTO{})
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(resp.Entries, "\n")
	}
	nodes["w3"].err = errors.New("not to be asked")
	nodes["w2"].trials = []*pb.ObjectTrialStatus{{Slot: "netdp", Id: id, State: "confirmed"}}
	for _, c := range []struct {
		trial pb.ObjectTrialStatus
		want  string
	}{
		{pb.ObjectTrialStatus{Slot: "netdp", Id: id, State: "pending", Deadline: by}, "on trial until 2026-01-02T03:04:05Z"},
		{pb.ObjectTrialStatus{Slot: "netdp", Id: id, State: "reverted", Deadline: by}, "went back"},
		{pb.ObjectTrialStatus{Slot: "netdp", Id: id, State: "revert_failed", Deadline: by, Error: "busy"}, "going back fails: busy"},
		{pb.ObjectTrialStatus{Slot: "netdp", Id: "netdp@1", State: "confirmed"}, "not on trial there"},
	} {
		nodes["w1"].trials = []*pb.ObjectTrialStatus{&c.trial}
		if got := diff(); !strings.HasPrefix(got, cn("w1")+" netdp netdp: ") || !strings.Contains(got, c.want) || strings.Contains(got, "\n") {
			t.Errorf("%s: diff = %q, want one line about w1 with %q", c.trial.State, got, c.want)
		}
	}
	nodes["w1"].err = &rpc.RPCError{Status: framewire.RPCStatus_Unimplemented}
	nodes["w2"].err = errors.New("gone")
	s.PushError = func() error { return errors.New("failed") }
	got := diff()
	for _, want := range []string{cn("w1") + ": no trials", cn("w2") + ": ERROR gone", "push: failed"} {
		if !strings.Contains(got, want) {
			t.Errorf("diff = %q, want %q", got, want)
		}
	}
}

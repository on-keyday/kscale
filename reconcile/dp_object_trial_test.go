package reconcile

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
	"github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/rpc"
	framewire "github.com/on-keyday/kscale/rpc/wire"
)

// fakeObjectNode records the pushes a node gets and answers ObjectTrials.
type fakeObjectNode struct {
	trials    []*pb.ObjectTrialStatus
	trialsErr error
	asked     int
	pushes    []*pb.DataplaneServiceSyncObjectsRequest
}

func (n *fakeObjectNode) SyncObjects(_ context.Context, req *pb.DataplaneServiceSyncObjectsRequest) (*wkt.Empty, error) {
	n.pushes = append(n.pushes, req)
	return &wkt.Empty{}, nil
}

// SyncObjectsByDigest holds every file.
func (n *fakeObjectNode) SyncObjectsByDigest(_ context.Context, req *pb.DataplaneServiceSyncObjectsByDigestRequest) (*pb.DataplaneServiceSyncObjectsByDigestResponse, error) {
	n.pushes = append(n.pushes, &pb.DataplaneServiceSyncObjectsRequest{Objects: req.Objects})
	return &pb.DataplaneServiceSyncObjectsByDigestResponse{}, nil
}

func (n *fakeObjectNode) ObjectTrials(context.Context, *wkt.Empty) (*pb.DataplaneServiceObjectTrialsResponse, error) {
	n.asked++
	if n.trialsErr != nil {
		return nil, n.trialsErr
	}
	return &pb.DataplaneServiceObjectTrialsResponse{Trials: n.trials}, nil
}

// lastTrial is the trial the node's last push carried for slot (nil: none).
func (n *fakeObjectNode) lastTrial(t *testing.T, slot string) *pb.ObjectTrial {
	t.Helper()
	if len(n.pushes) == 0 {
		t.Fatal("no push")
	}
	for _, d := range n.pushes[len(n.pushes)-1].Objects {
		if d.Slot == slot {
			return d.Trial
		}
	}
	t.Fatalf("last push has no slot %q", slot)
	return nil
}

var readAny = &fakeCPFiles{files: map[string]string{"n.o": "X", "c.o": "X", "p.o": "X"}}

const s2Workload = "s2.workload.dp.system.kscale.local"

func trialEntry(name, node, slot string, rev uint64, within uint32, files ...string) *pbaccess.ResourceDpObjectActionGetResponseDTO {
	d := dpObj(name, node, slot, files...)
	d.Revision = rev
	d.ConfirmWithin = within
	return d
}

func TestPushDpObjectsWithoutConfirmWithinCarriesNoTrial(t *testing.T) {
	items := []*pbaccess.ResourceDpObjectActionGetResponseDTO{trialEntry("netdp", "*", "netdp", 7, 0, "main=n.o")}
	n := &fakeObjectNode{trialsErr: &rpc.RPCError{Status: framewire.RPCStatus_Unimplemented}}
	if err := pushDpObjects(context.Background(), items, "workload", s1Workload, NewDpObjectTrials(), readAny, n); err != nil {
		t.Fatal(err)
	}
	if tr := n.lastTrial(t, "netdp"); tr != nil {
		t.Fatalf("trial = %v, want none without confirm_within", tr)
	}
	if n.asked != 0 {
		t.Fatalf("ObjectTrials asked %d times, want never (an agent without trials keeps working)", n.asked)
	}
}

func TestPushDpObjectsCarriesTheTrialUntilTheNodeConfirmed(t *testing.T) {
	items := []*pbaccess.ResourceDpObjectActionGetResponseDTO{
		trialEntry("netdp", "*", "netdp", 7, 30, "main=n.o"),
		trialEntry("cap", "*", "capture", 8, 0, "main=c.o"),
	}
	trials := NewDpObjectTrials()
	ctx := context.Background()
	n1, n2 := &fakeObjectNode{}, &fakeObjectNode{}
	if err := pushDpObjects(ctx, items, "workload", s1Workload, trials, readAny, n1); err != nil {
		t.Fatal(err)
	}
	tr := n1.lastTrial(t, "netdp")
	if tr == nil || tr.Id != "netdp@7" || tr.Within != 30*time.Second {
		t.Fatalf("trial = %v, want netdp@7 within 30s", tr)
	}
	if tr := n1.lastTrial(t, "capture"); tr != nil {
		t.Fatalf("capture trial = %v, want none (its entry has no confirm_within)", tr)
	}

	// Once the control plane knows s1 confirmed the trial, s1's pushes stop
	// carrying it (a restarted agent would take it as a new trial and revert);
	// s2, which did not confirm, still gets it.
	trials.Confirmed(s1Workload, "netdp", "netdp@7")
	asked := n1.asked
	if err := pushDpObjects(ctx, items, "workload", s1Workload, trials, readAny, n1); err != nil {
		t.Fatal(err)
	}
	if tr := n1.lastTrial(t, "netdp"); tr != nil {
		t.Fatalf("trial after the confirm = %v, want none", tr)
	}
	if n1.asked != asked {
		t.Fatal("ObjectTrials asked although no trial was to be sent")
	}
	if err := pushDpObjects(ctx, items, "workload", s2Workload, trials, readAny, n2); err != nil {
		t.Fatal(err)
	}
	if tr := n2.lastTrial(t, "netdp"); tr == nil || tr.Id != "netdp@7" {
		t.Fatalf("s2 trial = %v, want netdp@7 (s2 did not confirm)", tr)
	}

	// Re-applying the entry is a new attempt: s1 gets a trial again.
	items[0] = trialEntry("netdp", "*", "netdp", 9, 30, "main=n.o")
	if err := pushDpObjects(ctx, items, "workload", s1Workload, trials, readAny, n1); err != nil {
		t.Fatal(err)
	}
	if tr := n1.lastTrial(t, "netdp"); tr == nil || tr.Id != "netdp@9" {
		t.Fatalf("trial after a re-apply = %v, want netdp@9", tr)
	}
}

// A restarted control plane has forgotten the confirms; it learns them from the
// node before it would send the trial again.
func TestPushDpObjectsLearnsAConfirmFromTheNode(t *testing.T) {
	items := []*pbaccess.ResourceDpObjectActionGetResponseDTO{trialEntry("netdp", "*", "netdp", 7, 30, "main=n.o")}
	trials := NewDpObjectTrials()
	ctx := context.Background()
	n := &fakeObjectNode{trials: []*pb.ObjectTrialStatus{
		{Slot: "netdp", Id: "netdp@5", State: "confirmed"}, // an older attempt: not this one
	}}
	if err := pushDpObjects(ctx, items, "workload", s1Workload, trials, readAny, n); err != nil {
		t.Fatal(err)
	}
	if tr := n.lastTrial(t, "netdp"); tr == nil || tr.Id != "netdp@7" {
		t.Fatalf("trial = %v, want netdp@7 (the node confirmed another attempt)", tr)
	}
	n.trials = []*pb.ObjectTrialStatus{{Slot: "netdp", Id: "netdp@7", State: "pending"}}
	if err := pushDpObjects(ctx, items, "workload", s1Workload, trials, readAny, n); err != nil {
		t.Fatal(err)
	}
	if tr := n.lastTrial(t, "netdp"); tr == nil {
		t.Fatal("no trial while the node's trial is pending, want it sent again (same attempt)")
	}
	n.trials = []*pb.ObjectTrialStatus{{Slot: "netdp", Id: "netdp@7", State: "confirmed"}}
	if err := pushDpObjects(ctx, items, "workload", s1Workload, trials, readAny, n); err != nil {
		t.Fatal(err)
	}
	if tr := n.lastTrial(t, "netdp"); tr != nil {
		t.Fatalf("trial = %v, want none once the node reports it confirmed", tr)
	}
	// Recorded: the next push neither asks nor sends the trial, even if the agent
	// restarted and reports nothing.
	n.trials, n.asked = nil, 0
	if err := pushDpObjects(ctx, items, "workload", s1Workload, trials, readAny, n); err != nil {
		t.Fatal(err)
	}
	if tr := n.lastTrial(t, "netdp"); tr != nil || n.asked != 0 {
		t.Fatalf("trial = %v, asked = %d, want no trial and no question", tr, n.asked)
	}
}

// An agent that predates trials would drop the trial and load the set at once,
// with nothing to revert it: such a node gets no push and keeps what it runs.
func TestPushDpObjectsWithholdsATrialFromAnAgentWithoutTrials(t *testing.T) {
	items := []*pbaccess.ResourceDpObjectActionGetResponseDTO{
		trialEntry("netdp", "*", "netdp", 7, 30, "main=n.o"),
		trialEntry("cap", "*", "capture", 8, 0, "main=c.o"),
	}
	n := &fakeObjectNode{trialsErr: &rpc.RPCError{Status: framewire.RPCStatus_Unimplemented}}
	err := pushDpObjects(context.Background(), items, "workload", s1Workload, NewDpObjectTrials(), readAny, n)
	if err == nil || !strings.Contains(err.Error(), "does not support trials") || !strings.Contains(err.Error(), `"netdp"`) {
		t.Fatalf("err = %v, want the unsupported trial named", err)
	}
	if len(n.pushes) != 0 {
		t.Fatalf("pushes = %v, want none", n.pushes)
	}
}

// The agent forgets a confirm when its slot loads another set; so does the CP, or
// it would later push the confirmed attempt without the trial the agent needs.
func TestPushDpObjectsForgetsAConfirmWhenTheSlotMovesOn(t *testing.T) {
	all := trialEntry("netdp", "*", "netdp", 7, 30, "main=n.o")
	trials := NewDpObjectTrials()
	trials.Confirmed(s1Workload, "netdp", "netdp@7")
	ctx := context.Background()
	n := &fakeObjectNode{}
	override := []*pbaccess.ResourceDpObjectActionGetResponseDTO{all, trialEntry("pin", s1Workload, "netdp", 8, 0, "main=p.o")}
	if err := pushDpObjects(ctx, override, "workload", s1Workload, trials, readAny, n); err != nil {
		t.Fatal(err)
	}
	if err := pushDpObjects(ctx, []*pbaccess.ResourceDpObjectActionGetResponseDTO{all}, "workload", s1Workload, trials, readAny, n); err != nil {
		t.Fatal(err)
	}
	if tr := n.lastTrial(t, "netdp"); tr == nil || tr.Id != "netdp@7" {
		t.Fatalf("trial = %v, want netdp@7 again once the slot ran another set", tr)
	}
}

// Any other failure of the question is no sign of what the agent supports: no push.
func TestPushDpObjectsWithoutAnAnswerAboutTrials(t *testing.T) {
	items := []*pbaccess.ResourceDpObjectActionGetResponseDTO{trialEntry("netdp", "*", "netdp", 7, 30, "main=n.o")}
	lost := errors.New("connection lost")
	n := &fakeObjectNode{trialsErr: lost}
	if err := pushDpObjects(t.Context(), items, "workload", s1Workload, NewDpObjectTrials(), readAny, n); !errors.Is(err, lost) {
		t.Fatalf("err = %v, want %v", err, lost)
	}
	if len(n.pushes) != 0 {
		t.Fatalf("pushes = %v, want none", n.pushes)
	}
}

// noObjects is an agent from before dp_object.
type noObjects struct{ fakeObjectNode }

func (*noObjects) SyncObjects(context.Context, *pb.DataplaneServiceSyncObjectsRequest) (*wkt.Empty, error) {
	return nil, &rpc.RPCError{Status: framewire.RPCStatus_Unimplemented}
}

func (*noObjects) SyncObjectsByDigest(context.Context, *pb.DataplaneServiceSyncObjectsByDigestRequest) (*pb.DataplaneServiceSyncObjectsByDigestResponse, error) {
	return nil, &rpc.RPCError{Status: framewire.RPCStatus_Unimplemented}
}

// Nothing to converge is a success on such an agent; a declared set is not.
func TestPushDpObjectsToAnAgentWithoutDpObject(t *testing.T) {
	if err := pushDpObjects(t.Context(), nil, "workload", s1Workload, NewDpObjectTrials(), readAny, &noObjects{}); err != nil {
		t.Fatalf("empty set: %v", err)
	}
	items := []*pbaccess.ResourceDpObjectActionGetResponseDTO{trialEntry("netdp", "*", "netdp", 7, 0, "main=n.o")}
	if err := pushDpObjects(t.Context(), items, "workload", s1Workload, NewDpObjectTrials(), readAny, &noObjects{}); !isUnimplemented(err) {
		t.Fatalf("err = %v, want the agent's Unimplemented", err)
	}
}

// After a revert the other entries still reach the node, and the entry has two ways back:
// applied without confirm_within it is in force, applied with it it is on trial again.
func TestPushDpObjectsAfterARevert(t *testing.T) {
	for _, within := range []uint32{0, 3600} {
		f := newObjectFixture(t)
		trials := NewDpObjectTrials()
		push := func(items ...*pbaccess.ResourceDpObjectActionGetResponseDTO) {
			t.Helper()
			if err := pushDpObjects(t.Context(), items, "l4lb", "s1.l4lb.dp.system.kscale.local", trials, f.files, localNode{f.agent}); err != nil {
				t.Fatal(err)
			}
		}
		state := func() string {
			t.Helper()
			resp, err := f.agent.ObjectTrials(t.Context(), &wkt.Empty{})
			if err != nil {
				t.Fatal(err)
			}
			if len(resp.Trials) == 0 {
				return ""
			}
			return resp.Trials[0].Id + " " + resp.Trials[0].State
		}
		push(trialEntry("lb", "*", "balancer", 1, 0, "main=lb.o"))
		push(trialEntry("lb", "*", "balancer", 2, 1, "main=lb2.o"))
		for end := time.Now().Add(20 * time.Second); state() != "lb@2 reverted"; time.Sleep(20 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("trial = %q, want lb@2 reverted", state())
			}
		}
		push(trialEntry("lb", "*", "balancer", 2, 1, "main=lb2.o"))
		if f.slot.runs["main"] != "LB" || state() != "lb@2 reverted" {
			t.Fatalf("the slot runs %v, trial %q: want LB, and lb@2 reverted", f.slot.runs, state())
		}
		push(trialEntry("lb", "*", "balancer", 3, within, "main=lb2.o"))
		want := ""
		if within > 0 {
			want = "lb@3 pending"
		}
		if f.slot.runs["main"] != "LB2" || state() != want {
			t.Fatalf("applied with confirm_within %d: the slot runs %v, trial %q", within, f.slot.runs, state())
		}
	}
}

func TestRevertedTrials(t *testing.T) {
	batch := &pbstat.StatBatch{Stats: []*pbstat.Stats{nil, {}, {DpObject: &pbstat.DpObjectStat{ObjectTrials: &pbstat.StringList{Items: []string{
		"a a@1 pending deadline=2026-01-02T03:04:05Z",
		"b b@1 reverted deadline=2026-01-02T03:04:05Z",
		`c c@1 revert_failed deadline=2026-01-02T03:04:05Z error="x"`,
		"d reverted@1 confirmed",
	}}}}}}
	if got := RevertedTrials(batch); len(got) != 2 || got[0][0] != 'b' || got[1][0] != 'c' {
		t.Fatalf("got %q, want b and c", got)
	}
	if got := RevertedTrials(nil); got != nil {
		t.Fatalf("no stats: %q", got)
	}
}

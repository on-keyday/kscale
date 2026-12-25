package dataplane

import (
	"context"
	"log/slog"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
	"github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/stat"
)

// nopHooks is a Hooks that does nothing (an agent with no dp_object slots).
type nopHooks struct{}

func (nopHooks) DpType() string                            { return "test" }
func (nopHooks) Start(context.Context) error               { return nil }
func (nopHooks) Stop() error                               { return nil }
func (nopHooks) UpdateVip(netip.Addr, bool) error          { return nil }
func (nopHooks) RemoveVip(netip.Addr) error                { return nil }
func (nopHooks) SyncSecret(SecretConfig) error             { return nil }
func (nopHooks) BindInterface(string) error                { return nil }
func (nopHooks) UpdateMtu(uint16) error                    { return nil }
func (nopHooks) SetServerID(uint32)                        {}
func (nopHooks) UpdateDestinations([]stat.DestEntry) error { return nil }
func (nopHooks) UpdateRemote([]stat.DestEntry) error       { return nil }
func (nopHooks) Stats() []*pbstat.Stats                    { return nil }
func (nopHooks) PromMetrics() *stat.PromMetrics            { return nil }

// slotHooks is a Hooks whose agent offers dp_object slots.
type slotHooks struct {
	nopHooks
	slots map[string]ObjectSlot
}

func (h *slotHooks) ObjectSlots() map[string]ObjectSlot { return h.slots }

func newObjectService(t *testing.T, hooks Hooks) *dpService {
	t.Helper()
	logger := slog.New(slog.DiscardHandler)
	return &dpService{hooks: hooks, objects: newAgentObjects(filepath.Join(t.TempDir(), "dp_objects"), hooks, logger), logger: logger}
}

func TestSyncObjectsRPCLoadsAndReportsTheSlot(t *testing.T) {
	lb := &fakeSlot{}
	s := newObjectService(t, &slotHooks{slots: map[string]ObjectSlot{"balancer": lb}})

	_, err := s.SyncObjects(context.Background(), &pb.DataplaneServiceSyncObjectsRequest{
		Objects: []*pb.DesiredObject{obj("balancer", "main", "lb.o", "LB1")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(lb.loads) != 1 {
		t.Fatalf("loads = %d, want 1", len(lb.loads))
	}
	st := s.objectStat()
	if st == nil || st.DpObject == nil || st.DpObject.LoadedObjects == nil {
		t.Fatalf("objectStat = %v, want a dp_object entry", st)
	}
	if items := st.DpObject.LoadedObjects.Items; len(items) != 1 || !strings.HasPrefix(items[0], "balancer/main=lb.o@sha256:") {
		t.Fatalf("loaded_objects = %v", items)
	}
}

func TestObjectStatIsAbsentWhileNothingIsLoaded(t *testing.T) {
	s := newObjectService(t, &slotHooks{slots: map[string]ObjectSlot{"balancer": &fakeSlot{}}})
	if st := s.objectStat(); st != nil {
		t.Fatalf("objectStat = %v, want nil before any load", st)
	}
}

func TestSyncObjectsRPCWithoutSlotsAcceptsOnlyAnEmptySet(t *testing.T) {
	s := newObjectService(t, &nopHooks{})

	if _, err := s.SyncObjects(context.Background(), &pb.DataplaneServiceSyncObjectsRequest{}); err != nil {
		t.Fatalf("empty set on a slot-less agent: %v, want nil", err)
	}
	_, err := s.SyncObjects(context.Background(), &pb.DataplaneServiceSyncObjectsRequest{
		Objects: []*pb.DesiredObject{obj("balancer", "main", "lb.o", "LB1")},
	})
	if err == nil {
		t.Fatal("non-empty set on a slot-less agent succeeded, want an error")
	}
}

// trialObj is obj carrying a trial.
func trialObj(slot, role, name, content, id string, within time.Duration) *pb.DesiredObject {
	d := obj(slot, role, name, content)
	d.Trial = &pb.ObjectTrial{Id: id, Within: within}
	return d
}

func newTrialService(t *testing.T, slots map[string]ObjectSlot) (*dpService, *fakeTimers) {
	t.Helper()
	s := newObjectService(t, &slotHooks{slots: slots})
	ft := &fakeTimers{}
	s.objects.afterFunc = ft.afterFunc
	return s, ft
}

func syncReq(objs ...*pb.DesiredObject) *pb.DataplaneServiceSyncObjectsRequest {
	return &pb.DataplaneServiceSyncObjectsRequest{Objects: objs}
}

func reportedTrials(t *testing.T, s *dpService) []*pb.ObjectTrialStatus {
	t.Helper()
	resp, err := s.ObjectTrials(context.Background(), &wkt.Empty{})
	if err != nil {
		t.Fatal(err)
	}
	return resp.Trials
}

func trialStatItems(s *dpService) []string {
	st := s.objectStat()
	if st == nil || st.DpObject == nil || st.DpObject.ObjectTrials == nil {
		return nil
	}
	return st.DpObject.ObjectTrials.Items
}

func TestSyncObjectsRPCTrialRevertsWithoutConfirm(t *testing.T) {
	lb := &fakeSlot{}
	s, ft := newTrialService(t, map[string]ObjectSlot{"balancer": lb})
	ctx := context.Background()
	if _, err := s.SyncObjects(ctx, syncReq(obj("balancer", "main", "lb.o", "LB1"))); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SyncObjects(ctx, syncReq(trialObj("balancer", "main", "lb.o", "LB2", "lb@2", time.Minute))); err != nil {
		t.Fatal(err)
	}
	if lastLoad(t, lb) != "LB2" {
		t.Fatalf("last load = %q, want the trial set LB2", lastLoad(t, lb))
	}
	if ds := ft.live(); len(ds) != 1 || ds[0] != time.Minute {
		t.Fatalf("armed timers = %v, want the trial's deadline", ds)
	}
	tr := reportedTrials(t, s)
	if len(tr) != 1 || tr[0].Slot != "balancer" || tr[0].Id != "lb@2" || tr[0].State != "pending" || tr[0].Deadline.IsZero() {
		t.Fatalf("ObjectTrials = %v, want lb@2 pending with a deadline", tr)
	}
	if items := trialStatItems(s); len(items) != 1 || !strings.HasPrefix(items[0], "balancer lb@2 pending deadline=") {
		t.Fatalf("object_trials stat = %v", items)
	}

	ft.fire()

	if len(lb.loads) != 3 || lastLoad(t, lb) != "LB1" {
		t.Fatalf("loads = %v, want LB1 back after the deadline", lb.loads)
	}
	if tr := reportedTrials(t, s); len(tr) != 1 || tr[0].State != "reverted" {
		t.Fatalf("ObjectTrials = %v, want lb@2 reverted", tr)
	}
	if _, err := s.ConfirmObject(ctx, &pb.DataplaneServiceConfirmObjectRequest{Slot: "balancer", TrialId: "lb@2"}); err == nil {
		t.Fatal("ConfirmObject after the revert succeeded, want an error")
	}
	// The control plane pushing the same attempt again does not load it again.
	if _, err := s.SyncObjects(ctx, syncReq(trialObj("balancer", "main", "lb.o", "LB2", "lb@2", time.Minute))); err != nil {
		t.Fatalf("re-push of the reverted attempt: %v", err)
	}
	if tr := reportedTrials(t, s); len(tr) != 1 || tr[0].State != "reverted" {
		t.Fatalf("ObjectTrials after the re-push = %v, want lb@2 reverted", tr)
	}
	if len(lb.loads) != 3 {
		t.Fatalf("loads = %d, want no load for the reverted attempt", len(lb.loads))
	}
}

func TestConfirmObjectRPCKeepsTheTrialSet(t *testing.T) {
	lb := &fakeSlot{}
	s, ft := newTrialService(t, map[string]ObjectSlot{"balancer": lb})
	ctx := context.Background()
	if _, err := s.SyncObjects(ctx, syncReq(obj("balancer", "main", "lb.o", "LB1"))); err != nil {
		t.Fatal(err)
	}
	trialSet := syncReq(trialObj("balancer", "main", "lb.o", "LB2", "lb@2", time.Minute))
	if _, err := s.SyncObjects(ctx, trialSet); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ConfirmObject(ctx, &pb.DataplaneServiceConfirmObjectRequest{Slot: "balancer", TrialId: "lb@1"}); err == nil {
		t.Fatal("ConfirmObject of another trial ID succeeded, want an error")
	}
	if _, err := s.ConfirmObject(ctx, &pb.DataplaneServiceConfirmObjectRequest{Slot: "balancer", TrialId: "lb@2"}); err != nil {
		t.Fatal(err)
	}
	ft.fireAll() // the deadline passes (even a timer that lost the race to the stop)
	if len(lb.loads) != 2 || lastLoad(t, lb) != "LB2" {
		t.Fatalf("loads = %v, want LB2 kept after the confirm", lb.loads)
	}
	if tr := reportedTrials(t, s); len(tr) != 1 || tr[0].Id != "lb@2" || tr[0].State != "confirmed" || !tr[0].Deadline.IsZero() {
		t.Fatalf("ObjectTrials = %v, want lb@2 confirmed", tr)
	}
	if items := trialStatItems(s); len(items) != 1 || items[0] != "balancer lb@2 confirmed" {
		t.Fatalf("object_trials stat = %v", items)
	}
	// A control plane that forgot the confirm (restarted) sends the trial again: the
	// running agent neither reloads nor arms a new deadline.
	if _, err := s.SyncObjects(ctx, trialSet); err != nil {
		t.Fatal(err)
	}
	if len(lb.loads) != 2 || len(ft.live()) != 0 {
		t.Fatalf("loads = %d, timers = %v after the re-sent trial, want nothing new", len(lb.loads), ft.live())
	}
	if tr := reportedTrials(t, s); len(tr) != 1 || tr[0].State != "confirmed" {
		t.Fatalf("ObjectTrials = %v, want lb@2 still confirmed", tr)
	}
	// A plain push of another set ends the confirmed record.
	if _, err := s.SyncObjects(ctx, syncReq(obj("balancer", "main", "lb.o", "LB3"))); err != nil {
		t.Fatal(err)
	}
	if tr := reportedTrials(t, s); len(tr) != 0 {
		t.Fatalf("ObjectTrials = %v, want none once another set runs", tr)
	}
}

func TestSyncObjectsRPCWithoutTrialLoadsAtOnce(t *testing.T) {
	lb := &fakeSlot{}
	s, ft := newTrialService(t, map[string]ObjectSlot{"balancer": lb})
	if _, err := s.SyncObjects(context.Background(), syncReq(obj("balancer", "main", "lb.o", "LB1"))); err != nil {
		t.Fatal(err)
	}
	if len(ft.armed) != 0 || len(reportedTrials(t, s)) != 0 || trialStatItems(s) != nil {
		t.Fatalf("timers = %v, trials = %v, want none for a push without a trial", ft.armed, reportedTrials(t, s))
	}
}

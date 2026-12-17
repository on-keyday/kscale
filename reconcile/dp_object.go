package reconcile

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/rpc"
	framewire "github.com/on-keyday/kscale/rpc/wire"
)

// DpObjectDesired is the desired-state source the DpObject controller reconciles
// (satisfied by the generated dp_object store; schema.reconcile.custom keeps the loop
// hand-written here).
type DpObjectDesired interface {
	Desired() []*pbaccess.ResourceDpObjectActionGetResponseDTO
	OnChange(func())
	Generation() uint64
}

// DpObject wires the dp_object reconcile loop: each node gets its FULL desired set —
// per slot, the most specific matching entry, file contents read from the CP store —
// via DataplaneService.SyncObjects, on desired change, on node connect, and when a
// referenced cplane_file is re-uploaded. The agent unloads slots the set omits, so a
// node whose set can't be built completely (an ambiguous slot, an unreadable file)
// gets NO push and keeps running what it runs; the failure goes to status. An empty
// set to an agent that predates SyncObjects is not an error (nothing to converge).
// Pushes to one node run one at a time (pushQueue): the agent replaces its set with
// each push, so a stale set landing late would unload what a newer one loaded.
// An entry with confirm_within is pushed on trial until trials knows the node
// confirmed it (see pushDpObjects).
func DpObject(ctx context.Context, store DpObjectDesired, trials *DpObjectTrials, broker *dpbroker.Broker, readCPFile func(string) ([]byte, error), onCPFileUpload func(func(name string)), status *Status, logger *slog.Logger) {
	q := newPushQueue("dp_object", status, store.Generation, func(dpType string, p *peer.Peer) {
		gen := store.Generation() // read before Desired(): the set sent includes every change up to gen
		c := pb.NewDataplaneServiceClient(rpc.NewTrsfStreamSource(p.Streams(), logger))
		err := pushDpObjects(ctx, store.Desired(), dpType, p.CommonName(), trials, readCPFile, c)
		status.Record("dp_object", p.CommonName(), gen, time.Now(), err)
		if err != nil {
			logger.Error("reconcile dp_object: push failed", "node", p.CommonName(), "error", err)
		}
	})
	store.OnChange(func() { broker.ForEachNode(q.Push) })
	broker.OnConnect(q.Push)
	onCPFileUpload(func(name string) {
		if len(DpObjectReferences(store.Desired(), name)) > 0 {
			broker.ForEachNode(q.Push)
		}
	})
}

// dpObjectNode is the part of a node's DataplaneService a dp_object push uses.
type dpObjectNode interface {
	SyncObjects(context.Context, *pb.DataplaneServiceSyncObjectsRequest) (*wkt.Empty, error)
	ObjectTrials(context.Context, *wkt.Empty) (*pb.DataplaneServiceObjectTrialsResponse, error)
}

// pushDpObjects builds one node's set and pushes it. A slot whose entry sets
// confirm_within carries the trial "<entry>@<revision>" unless trials knows the node
// confirmed it. Before such a push the node is asked for its trials (ObjectTrials):
// a trial it reports confirmed is recorded and not sent again, and an agent that
// does not know trials (Unimplemented) gets no push at all, since it would load the
// set at once with nothing to revert it.
func pushDpObjects(ctx context.Context, items []*pbaccess.ResourceDpObjectActionGetResponseDTO, dpType, node string, trials *DpObjectTrials, readCPFile func(string) ([]byte, error), c dpObjectNode) error {
	sel, err := dpObjectsForNode(items, dpType, node)
	if err != nil {
		return err
	}
	want := trials.unconfirmed(node, sel)
	if len(want) > 0 {
		resp, err := c.ObjectTrials(ctx, &wkt.Empty{})
		if err != nil {
			if isUnimplemented(err) {
				return fmt.Errorf("dp_object %s: the node's agent does not support trials (confirm_within); update the agent; the node keeps what it runs", trialEntries(want))
			}
			return fmt.Errorf("dp_object: ask the node for its trials: %w", err)
		}
		for _, t := range resp.Trials {
			if t.State == "confirmed" && want[t.Slot].ID == t.Id && t.Id != "" {
				trials.Confirmed(node, t.Slot, t.Id)
				delete(want, t.Slot)
			}
		}
	}
	req, err := buildSyncObjects(sel, want, readCPFile)
	if err != nil {
		return err
	}
	if _, err := c.SyncObjects(ctx, req); err != nil {
		if len(req.Objects) == 0 && isUnimplemented(err) {
			return nil
		}
		return err
	}
	return nil
}

// DpObjectTrials is what the control plane knows of dp_object trials that nodes
// confirmed: per node and slot, the confirmed trial ID. Only the control plane can
// call a node's ConfirmObject, so whatever does it records the confirm here. The
// record lives in memory: a restarted control plane learns it again from each
// node's ObjectTrials, asked before the push on reconnect that would carry the
// trial. An agent that restarts after the control plane restarted and before that
// push has forgotten the confirm too: it gets the trial again (on a slot that runs
// nothing) and unloads the slot unless confirmed again.
type DpObjectTrials struct {
	mu        sync.Mutex
	confirmed map[string]map[string]string // node -> slot -> trial ID
}

// NewDpObjectTrials returns an empty record.
func NewDpObjectTrials() *DpObjectTrials {
	return &DpObjectTrials{confirmed: map[string]map[string]string{}}
}

// Confirmed records that node confirmed the slot's trial id: pushes to the node
// stop carrying it.
func (t *DpObjectTrials) Confirmed(node, slot, id string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.confirmed[node] == nil {
		t.confirmed[node] = map[string]string{}
	}
	t.confirmed[node][slot] = id
}

// unconfirmed returns the trials node's push carries: per selected slot whose entry
// sets confirm_within, its trial unless the node confirmed it. A slot whose
// selected entry no longer is the confirmed attempt forgets the confirm, as the
// agent does when it loads another set: coming back to that attempt is a new trial.
func (t *DpObjectTrials) unconfirmed(node string, sel map[string]*pbaccess.ResourceDpObjectActionGetResponseDTO) map[string]dpObjectTrial {
	t.mu.Lock()
	defer t.mu.Unlock()
	for slot, id := range t.confirmed[node] {
		if item := sel[slot]; item == nil || item.ConfirmWithin == 0 || DpObjectTrialID(item) != id {
			delete(t.confirmed[node], slot)
		}
	}
	out := map[string]dpObjectTrial{}
	for slot, item := range sel {
		if item.ConfirmWithin == 0 {
			continue
		}
		id := DpObjectTrialID(item)
		if t.confirmed[node][slot] == id {
			continue
		}
		out[slot] = dpObjectTrial{ID: id, Entry: item.Name, Within: time.Duration(item.ConfirmWithin) * time.Second}
	}
	return out
}

type dpObjectTrial struct {
	ID     string
	Entry  string
	Within time.Duration
}

// DpObjectTrialID names the attempt an entry's push makes: "<name>@<revision>". A
// re-apply of the entry (a new revision) is a new attempt, even with the same files.
func DpObjectTrialID(item *pbaccess.ResourceDpObjectActionGetResponseDTO) string {
	return fmt.Sprintf("%s@%d", item.Name, item.Revision)
}

func trialEntries(want map[string]dpObjectTrial) string {
	names := make([]string, 0, len(want))
	for _, t := range want {
		names = append(names, t.Entry)
	}
	sort.Strings(names)
	return fmt.Sprintf("%q", names)
}

// dpObjectsForNode selects, per slot, the most specific entry whose node selector
// matches the node. Two entries tying for a slot is an error for the whole node.
func dpObjectsForNode(items []*pbaccess.ResourceDpObjectActionGetResponseDTO, dpType, commonName string) (map[string]*pbaccess.ResourceDpObjectActionGetResponseDTO, error) {
	type pick struct {
		item *pbaccess.ResourceDpObjectActionGetResponseDTO
		spec int
		ties []string
	}
	best := map[string]*pick{}
	for _, item := range items {
		spec := dpbroker.MatchSelector(item.Node, dpType, commonName)
		if spec == 0 {
			continue
		}
		cur, ok := best[item.Slot]
		switch {
		case !ok || spec > cur.spec:
			best[item.Slot] = &pick{item: item, spec: spec, ties: []string{item.Name}}
		case spec == cur.spec:
			cur.ties = append(cur.ties, item.Name)
		}
	}
	out := map[string]*pbaccess.ResourceDpObjectActionGetResponseDTO{}
	var errs []error
	for slot, p := range best {
		if len(p.ties) > 1 {
			sort.Strings(p.ties)
			errs = append(errs, fmt.Errorf("dp_object slot %q: entries %q match equally specifically", slot, p.ties))
			continue
		}
		out[slot] = p.item
	}
	return out, errors.Join(errs...)
}

// buildSyncObjects turns the selected entries into the node's push, reading each
// "<role>=<cplane_file>" from the CP store. Any broken slot fails the whole push.
// trials (slot -> trial) are the slots pushed on trial.
func buildSyncObjects(sel map[string]*pbaccess.ResourceDpObjectActionGetResponseDTO, trials map[string]dpObjectTrial, readCPFile func(string) ([]byte, error)) (*pb.DataplaneServiceSyncObjectsRequest, error) {
	slots := make([]string, 0, len(sel))
	for slot := range sel {
		slots = append(slots, slot)
	}
	sort.Strings(slots)
	req := &pb.DataplaneServiceSyncObjectsRequest{}
	var errs []error
	for _, slot := range slots {
		item := sel[slot]
		d := &pb.DesiredObject{Slot: slot}
		if t, ok := trials[slot]; ok {
			d.Trial = &pb.ObjectTrial{Id: t.ID, Within: t.Within}
		}
		for _, spec := range item.Files {
			role, name, ok := strings.Cut(spec, "=")
			if !ok || role == "" || name == "" {
				errs = append(errs, fmt.Errorf("dp_object %q: file %q: want <role>=<cplane_file>", item.Name, spec))
				continue
			}
			content, err := readCPFile(name)
			if err != nil {
				errs = append(errs, fmt.Errorf("dp_object %q: read cplane file %s: %w", item.Name, name, err))
				continue
			}
			d.Files = append(d.Files, &pb.ObjectFile{Role: role, Name: name, Content: content})
		}
		req.Objects = append(req.Objects, d)
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return req, nil
}

// DpObjectReferences returns the (sorted) names of the dp_object entries whose files
// use the cplane_file name — the guard against deleting a file still in use or
// changing its content. A file is compared by its last path element, as the store
// reads it, so "main=./lb.o" uses lb.o too.
func DpObjectReferences(items []*pbaccess.ResourceDpObjectActionGetResponseDTO, name string) []string {
	var refs []string
	for _, item := range items {
		for _, spec := range item.Files {
			if _, file, ok := strings.Cut(spec, "="); ok && file != "" && filepath.Base(file) == filepath.Base(name) {
				refs = append(refs, item.Name)
				break
			}
		}
	}
	sort.Strings(refs)
	return refs
}

func isUnimplemented(err error) bool {
	var rpcErr *rpc.RPCError
	return errors.As(err, &rpcErr) && rpcErr.Status == framewire.RPCStatus_Unimplemented
}

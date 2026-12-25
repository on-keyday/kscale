package reconcile

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
	"github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/rpc"
	framewire "github.com/on-keyday/kscale/rpc/wire"
	"github.com/on-keyday/kscale/service/cplanefile"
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
// per slot, the most specific matching entry, with the content only of files the node
// does not hold — via DataplaneService.SyncObjectsByDigest, on desired change, on node connect, and when a
// referenced cplane_file is re-uploaded. The agent unloads slots the set omits, so a
// node whose set can't be built completely (an ambiguous slot, an unreadable file)
// gets NO push and keeps running what it runs; the failure goes to status. An empty
// set to an agent that predates SyncObjects is not an error (nothing to converge).
// Pushes to one node run one at a time (pushQueue): the agent replaces its set with
// each push, so a stale set landing late would unload what a newer one loaded.
// An entry with confirm_within is pushed on trial until trials knows the node
// confirmed it (see pushDpObjects).
func DpObject(ctx context.Context, store DpObjectDesired, trials *DpObjectTrials, broker *dpbroker.Broker, files NodeFileContent, status *Status, logger *slog.Logger) {
	q := newPushQueue("dp_object", status, store.Generation, func(dpType string, p *peer.Peer) {
		gen := store.Generation() // read before Desired(): the set sent includes every change up to gen
		c := pb.NewDataplaneServiceClient(rpc.NewTrsfStreamSource(p.Streams(), logger))
		err := pushDpObjects(ctx, store.Desired(), dpType, p.CommonName(), trials, files, c)
		status.Record("dp_object", p.CommonName(), gen, time.Now(), err)
		if err != nil {
			logger.Error("reconcile dp_object: push failed", "node", p.CommonName(), "error", err)
		}
	})
	store.OnChange(func() { broker.ForEachNode(q.Push) })
	broker.OnConnect(q.Push)
	files.OnUpload(func(name string) {
		if len(DpObjectReferences(store.Desired(), name)) > 0 {
			broker.ForEachNode(q.Push)
		}
	})
}

// dpObjectNode is the part of a node's DataplaneService a dp_object push uses.
type dpObjectNode interface {
	SyncObjects(context.Context, *pb.DataplaneServiceSyncObjectsRequest) (*wkt.Empty, error)
	SyncObjectsByDigest(context.Context, *pb.DataplaneServiceSyncObjectsByDigestRequest) (*pb.DataplaneServiceSyncObjectsByDigestResponse, error)
	ObjectTrials(context.Context, *wkt.Empty) (*pb.DataplaneServiceObjectTrialsResponse, error)
}

// pushDpObjects builds one node's set and pushes it. A slot whose entry sets
// confirm_within carries the trial "<entry>@<revision>" unless trials knows the node
// confirmed it. Before such a push the node is asked for its trials (ObjectTrials):
// a trial it reports confirmed is recorded and not sent again, and an agent that
// does not know trials (Unimplemented) gets no push at all, since it would load the
// set at once with nothing to revert it. A trial the node reports reverted is sent as
// before: the slot stays declared, and the agent leaves it as it is.
func pushDpObjects(ctx context.Context, items []*pbaccess.ResourceDpObjectActionGetResponseDTO, dpType, node string, trials *DpObjectTrials, files NodeFileContent, c dpObjectNode) error {
	sel, err := dpObjectsForNode(items, dpType, node)
	if err != nil {
		return err
	}
	want := trials.unconfirmed(node, sel)
	if len(want) > 0 {
		resp, err := c.ObjectTrials(ctx, &wkt.Empty{})
		if err != nil {
			if isUnimplemented(err) {
				return fmt.Errorf("dp_object %s: the node's agent does not support trials (confirm_within); update the agent, or apply without confirm_within; the node keeps what it runs, and gets no other dp_object either", trialEntries(want))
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
	objects, err := describeObjects(sel, want, files)
	if err != nil {
		return err
	}
	if len(objects) == 0 {
		_, err := c.SyncObjects(ctx, &pb.DataplaneServiceSyncObjectsRequest{})
		if isUnimplemented(err) {
			return nil
		}
		return err
	}
	return sendObjects(ctx, objects, files, c)
}

// sendObjects sends the described set without contents, and again with those the node
// answers it lacks, until it lacks none. A second answer can name more: files the first
// one found there may be gone. An agent that predates SyncObjectsByDigest is sent
// SyncObjects with all contents.
func sendObjects(ctx context.Context, objects []*pb.DesiredObject, files NodeFileContent, c dpObjectNode) error {
	for {
		resp, err := c.SyncObjectsByDigest(ctx, &pb.DataplaneServiceSyncObjectsByDigestRequest{Objects: objects})
		if isUnimplemented(err) {
			if _, err := attachContents(objects, files, func(string) bool { return true }); err != nil {
				return err
			}
			_, err := c.SyncObjects(ctx, &pb.DataplaneServiceSyncObjectsRequest{Objects: objects})
			return err
		}
		if err != nil || len(resp.Missing) == 0 {
			return err
		}
		n, err := attachContents(objects, files, func(digest string) bool { return slices.Contains(resp.Missing, digest) })
		if err != nil {
			return err
		}
		if n == 0 { // each round attaches a file or ends here
			return fmt.Errorf("dp_object: the node asks for content that it was sent or that is not in its set: %q", resp.Missing)
		}
	}
}

// emptyContent is the digest of an empty file, which has no content to attach.
var emptyContent = cplanefile.Digest(nil)

// attachContents puts the content into every file without one whose digest is wanted,
// and returns how many. The digest becomes that of the content read now: an upload
// since the set was described is sent as is.
func attachContents(objects []*pb.DesiredObject, files NodeFileContent, wanted func(digest string) bool) (n int, err error) {
	for _, d := range objects {
		for _, f := range d.Files {
			if len(f.Content) > 0 || f.Digest == emptyContent || !wanted(f.Digest) {
				continue
			}
			content, desc, err := files.ReadCurrent(f.Name)
			if err != nil {
				return n, fmt.Errorf("dp_object slot %q: read cplane file %s: %w", d.Slot, f.Name, err)
			}
			f.Content, f.Digest = content, desc.Digest
			n++
		}
	}
	return n, nil
}

// DpObjectTrials is what the control plane knows of dp_object trials that nodes
// confirmed: per node and slot, the confirmed trial ID. Only the control plane can
// call a node's ConfirmObject; dpobject.Service.Confirm does, and records it here. The
// record lives in memory: a restarted control plane learns it again from each
// node's ObjectTrials, asked before the push on reconnect that would carry the
// trial. An agent that restarts before that push has forgotten the confirm too, but
// its checkpoint names the set, and a trial of the recorded set is confirmed at once
// (dataplane.Restorable). Only without that does the slot need another confirm.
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

// DpObjectsOn returns, by slot, the entries in force on a node. A slot that two entries
// tie for is not among them.
func DpObjectsOn(items []*pbaccess.ResourceDpObjectActionGetResponseDTO, dpType, commonName string) map[string]*pbaccess.ResourceDpObjectActionGetResponseDTO {
	sel, _ := dpObjectsForNode(items, dpType, commonName)
	return sel
}

// describeObjects turns the selected entries into the node's set, each
// "<role>=<cplane_file>" with the digest of its content but not the content. Any broken
// slot fails the whole push. trials (slot -> trial) are the slots pushed on trial.
func describeObjects(sel map[string]*pbaccess.ResourceDpObjectActionGetResponseDTO, trials map[string]dpObjectTrial, files NodeFileContent) ([]*pb.DesiredObject, error) {
	slots := make([]string, 0, len(sel))
	for slot := range sel {
		slots = append(slots, slot)
	}
	sort.Strings(slots)
	var objects []*pb.DesiredObject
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
			desc, err := files.Current(name)
			if err != nil {
				errs = append(errs, fmt.Errorf("dp_object %q: cplane file %s: %w", item.Name, name, err))
				continue
			}
			d.Files = append(d.Files, &pb.ObjectFile{Role: role, Name: name, Digest: desc.Digest})
		}
		objects = append(objects, d)
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return objects, nil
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

// RevertedTrials returns what a node's stats say of dp_object trials that nobody confirmed
// in time (Stats dp_object.object_trials, "<slot> <id> <state> deadline=..."), as
// "<slot> <id> <state> deadline=...".
func RevertedTrials(batch *pbstat.StatBatch) []string {
	if batch == nil {
		return nil
	}
	var out []string
	for _, st := range batch.Stats {
		if st == nil || st.DpObject == nil || st.DpObject.ObjectTrials == nil {
			continue
		}
		for _, item := range st.DpObject.ObjectTrials.Items {
			head, _, _ := strings.Cut(item, " deadline=")
			if strings.HasSuffix(head, " reverted") || strings.HasSuffix(head, " revert_failed") {
				out = append(out, item)
			}
		}
	}
	return out
}

package dataplane

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/on-keyday/kscale/access/audit"
	"github.com/on-keyday/kscale/internal/privfile"
	pb "github.com/on-keyday/kscale/protobuf/proto"
)

// ObjectSlot is one named load point an agent offers to the dp_object resource
// (l4lb "balancer", workload "netdp", observer "capture"). A slot loads a set of
// files TOGETHER: one dp_object entry is one load unit, so its files never switch
// separately.
type ObjectSlot interface {
	// Load replaces what the slot runs with files (role -> path) at once. On error
	// the slot must keep running what it ran before.
	Load(files map[string]string) error
	// Unload stops running the slot's objects (no dp_object declares it any more).
	Unload() error
}

// ErrKept is what the Unload of an AdoptedSlot returns when what runs there is not, or
// not yet, known to be undeclared: dp_object loaded nothing into the slot, and something
// else may select what runs. The slot then sees to it itself.
var ErrKept = errors.New("kept: what runs was not selected by a dp_object, or that is not known yet")

// AdoptedSlot is an optional ObjectSlot capability: a slot that, when the agent
// started, took over objects an earlier run of the agent left running (pinned),
// before any set was loaded into it. A sync whose set does not declare such a
// slot unloads it, as it unloads a slot it loaded itself: the declaration may
// have been deleted while the agent was down. A slot that runs something of its own in
// place of a set it refused reports true as well: no set was loaded there either.
// Its Unload may answer ErrKept.
type AdoptedSlot interface {
	Adopted() bool
}

// ObjectSlots is an optional Hooks capability: the slots this agent loads dp_object
// sets into, by name. Agents without it accept only an empty SyncObjects.
type ObjectSlots interface {
	ObjectSlots() map[string]ObjectSlot
}

// ObjectManager converges an agent's slots to the dp_object set the control plane
// pushes (SyncObjects). Files land in dir under content-addressed names, so a new
// set never overwrites the files a running set was loaded from; after each sync,
// files no loaded set (and no set a trial may revert to) references are removed
// (dir is owned by the manager). dataplane.Run builds one per agent; it is exported
// so an agent's tests can drive their slots through the same Sync.
//
// A set can be loaded on trial (SyncTrials): the manager keeps the set the slot ran
// before, and if Confirm does not name the trial before its deadline, the manager
// itself loads that set again (or unloads the slot, if it ran nothing). The revert
// needs nothing from the control plane, so it also undoes an object that cut the
// node off from it. See ObjectTrial for what a trial's re-push does.
//
// The manager also knows, per slot, the last set that was declared and loaded
// outside an unresolved trial (Recorded). A Restorable agent's checkpoint keeps
// that list, hands it to the next process (seed), and loads it when the control
// plane stays away (restore). The files of these sets are kept in dir.
type ObjectManager struct {
	dir    string
	slots  map[string]ObjectSlot
	logger *slog.Logger
	// changes records the reverts, which this node makes by itself, in its own log: the
	// control plane may be out of reach, and only reads the outcome later (Trials).
	changes audit.ChangeAudit
	// afterFunc runs f after d unless the returned stop is called first
	// (time.AfterFunc; tests replace it to fire deadlines by hand).
	afterFunc func(d time.Duration, f func()) (stop func() bool)
	// revertRetry is how long a failed revert waits before it is tried again.
	revertRetry time.Duration

	mu        sync.Mutex
	loaded    map[string]map[string]objectFile // slot -> role -> file
	trials    map[string]*slotTrial            // slot -> its unresolved or reverted trial
	confirmed map[string]string                // slot -> ID of the confirmed trial it runs
	recorded  map[string]map[string]objectFile // slot -> role -> file of the set to restore (Recorded)
	timerSeq  uint64
	// checkpointed: Recorded is kept on disk, and the owner calls collect once it
	// has written it: a file the disk still names must not go before that.
	checkpointed bool
}

// ObjectTrial asks SyncTrials to load a slot's set on trial: unless Confirm(slot,
// ID) arrives within Within of the load, the slot goes back to what it ran before.
//
// ID names the attempt, not the set: e.g. the revision of the dp_object entry that
// declares the slot, which changes only when that entry is written. The control
// plane re-pushes the full set on every change and reconnect, so a push of the same
// set under the same ID is the same attempt: it neither restarts the deadline nor,
// after a revert, loads the reverted set again (no error: Trials reports the revert);
// otherwise an object that cuts the node off from the control plane would be
// reverted, reconnect, be pushed again and cut it again, once per deadline. To retry
// a reverted set, push it under a new ID. A push of the set without a trial declares it
// in force: it ends the trial in any state, and loads the set if it was reverted, as a
// plain commit after a confirmed one does (RFC 6241 8.4). A pusher that still
// wants the trial therefore always sends it. A revert that keeps failing is retried
// until it succeeds, another set or a new ID is pushed, or the slot is undeclared
// and unloaded; it cannot be confirmed any more. A trial on a slot that is
// undeclared but failed to unload still reverts at its deadline (the next push
// retries the unload).
//
// Trials live in memory only, and a set on an unresolved trial is not restored
// after a restart (Recorded); one that is pinned runs on, though (AdoptedSlot),
// and nothing reverts it until the control plane pushes. A pusher sends a trial until it is confirmed and
// not after: an agent restarted with nothing loaded and nothing recorded would take a
// confirmed set pushed under its old trial as a new trial, and unload it at the deadline.
type ObjectTrial struct {
	ID     string
	Within time.Duration
}

type trialState int

const (
	trialPending      trialState = iota // the trial set runs, waiting for Confirm
	trialRevertFailed                   // past the deadline; reverting failed and is retried
	trialReverted                       // past the deadline; the slot runs the restore set again
)

func (s trialState) String() string {
	switch s {
	case trialPending:
		return "pending"
	case trialRevertFailed:
		return "revert_failed"
	default:
		return "reverted"
	}
}

// slotTrial is a slot's trial: the set under test and the set to go back to.
type slotTrial struct {
	id       string
	set      map[string]objectFile // the set under trial
	restore  map[string]objectFile // what the slot ran before; nil: nothing (revert unloads)
	deadline time.Time
	state    trialState
	err      error  // the last revert error (trialRevertFailed)
	seq      uint64 // the armed timer's number; a timer whose number is stale does nothing
	stop     func() bool
}

type objectFile struct {
	name string // the CP store name
	sum  string // hex sha256 of the content
	path string // where it lives in dir
}

// NewObjectManager returns a manager that keeps the slots' files in dir.
func NewObjectManager(dir string, slots map[string]ObjectSlot, logger *slog.Logger) *ObjectManager {
	return &ObjectManager{
		dir:         dir,
		slots:       slots,
		logger:      logger,
		changes:     audit.WithChangeLog(audit.NewLoggerAudit(nil), logger),
		afterFunc:   func(d time.Duration, f func()) func() bool { return time.AfterFunc(d, f).Stop },
		revertRetry: 30 * time.Second,
		loaded:      map[string]map[string]objectFile{},
		trials:      map[string]*slotTrial{},
		confirmed:   map[string]string{},
		recorded:    map[string]map[string]objectFile{},
	}
}

// Sync loads every desired slot whose set differs from what it runs, unloads loaded
// slots the set no longer declares, then removes unreferenced files. A failing slot
// does not stop the others; all errors are returned joined. It is SyncTrials with
// no trial: a set it loads is in force at once.
func (m *ObjectManager) Sync(objects []*pb.DesiredObject) error {
	return m.SyncTrials(objects, nil)
}

// SyncTrials is Sync where trials (slot -> trial) loads those slots' sets on trial.
// A trial is resolved by Confirm, by its deadline (revert), or by a push for the slot
// that is not the same attempt: another set, the same one under another trial ID, or
// the same one without a trial, which puts it in force (ObjectTrial). A new trial
// started while one is unresolved reverts, if unconfirmed, to the set the slot ran
// before the first of them (the last set nobody left unconfirmed).
//
// A file whose content was left out (contentLeftOut) must be in dir already;
// otherwise SyncTrials changes nothing and fails. SyncHeld reports it instead.
func (m *ObjectManager) SyncTrials(objects []*pb.DesiredObject, trials map[string]ObjectTrial) error {
	missing, err := m.SyncHeld(objects, trials)
	if len(missing) > 0 {
		return fmt.Errorf("dp_object: the content of %q was not sent, and the node does not hold it", missing)
	}
	return err
}

// SyncHeld is SyncTrials for a set that may leave out the content of files. If dir
// lacks some of it, SyncHeld loads and unloads nothing and returns the digests of what is
// missing. The look and the sync are one step under the lock, so collect cannot remove
// a file in between.
func (m *ObjectManager) SyncHeld(objects []*pb.DesiredObject, trials map[string]ObjectTrial) (missing []string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if missing := m.missingLocked(objects, trials); len(missing) > 0 {
		return missing, nil
	}
	return nil, m.syncLocked(objects, trials)
}

// missingLocked returns the digests (sorted, each once) of the content that was left
// out, is not in dir and is needed to sync. A slot that syncLocked refuses, or whose
// trial is past its deadline, needs none: asking for it would have it sent on every push.
func (m *ObjectManager) missingLocked(objects []*pb.DesiredObject, trials map[string]ObjectTrial) []string {
	var missing []string
	for _, d := range objects {
		if _, ok := m.slots[d.Slot]; !ok {
			continue
		}
		want, err := m.validateSet(d)
		if err != nil {
			continue
		}
		trial, onTrial := trials[d.Slot]
		if tr := m.trials[d.Slot]; tr.sameAttempt(want, trial, onTrial) && tr.state != trialPending {
			continue
		}
		for _, f := range d.Files {
			if of := want[f.Role]; contentLeftOut(f) && !m.heldLocked(of) {
				missing = append(missing, digestPrefix+of.sum)
			}
		}
	}
	slices.Sort(missing)
	return slices.Compact(missing)
}

// contentLeftOut reports whether f says what its content is without carrying it.
func contentLeftOut(f *pb.ObjectFile) bool {
	return len(f.Content) == 0 && f.Digest != "" && f.Digest != emptyDigest
}

var emptyDigest = fmt.Sprintf("%s%x", digestPrefix, sha256.Sum256(nil))

// heldLocked reports whether f is in dir with its content.
func (m *ObjectManager) heldLocked(f objectFile) bool {
	err := checkFile(f)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		m.logger.Warn("dp_object: a file on disk is not usable; it is written again", "file", f.path, "error", err)
	}
	return err == nil
}

// syncLocked is SyncTrials once dir is known to hold what was left out.
func (m *ObjectManager) syncLocked(objects []*pb.DesiredObject, trials map[string]ObjectTrial) error {
	var errs []error
	desired := map[string]bool{}
	for _, d := range objects {
		if desired[d.Slot] {
			errs = append(errs, fmt.Errorf("dp_object slot %q: declared more than once", d.Slot))
			continue
		}
		desired[d.Slot] = true
	}
	for slot := range trials {
		if !desired[slot] {
			errs = append(errs, fmt.Errorf("dp_object slot %q: a trial for a slot the set does not declare", slot))
		}
	}
	for _, d := range objects {
		if err := m.syncSlotLocked(d, objects, trials); err != nil {
			errs = append(errs, err)
		}
	}
	for slot := range m.loaded {
		if desired[slot] {
			continue
		}
		if err := m.slots[slot].Unload(); err != nil {
			errs = append(errs, fmt.Errorf("dp_object slot %q: unload: %w", slot, err))
			continue
		}
		delete(m.loaded, slot)
		m.logger.Info("dp_object: slot unloaded", "slot", slot)
	}
	for slot, s := range m.slots {
		if _, running := m.loaded[slot]; desired[slot] || running {
			continue
		}
		if a, ok := s.(AdoptedSlot); !ok || !a.Adopted() {
			continue
		}
		err := s.Unload()
		if errors.Is(err, ErrKept) {
			m.logger.Info("dp_object: slot not declared; what an earlier run left, or a stand-in, runs on for now", "slot", slot)
			continue
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("dp_object slot %q: unload what an earlier run left: %w", slot, err))
			continue
		}
		m.logger.Info("dp_object: slot unloaded (taken over from an earlier run, not declared)", "slot", slot)
	}
	for slot := range m.trials {
		if _, running := m.loaded[slot]; !desired[slot] && !running {
			m.dropTrialLocked(slot)
		}
	}
	for slot := range m.confirmed {
		if _, running := m.loaded[slot]; !running {
			delete(m.confirmed, slot)
		}
	}
	for slot := range m.recorded {
		if !desired[slot] {
			delete(m.recorded, slot) // also when its unload failed: it is not declared
		}
	}
	for slot, set := range m.loaded {
		if desired[slot] && m.trials[slot] == nil {
			m.recorded[slot] = set
		}
	}
	if !m.checkpointed {
		if err := m.collectLocked(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (m *ObjectManager) syncSlotLocked(d *pb.DesiredObject, all []*pb.DesiredObject, trials map[string]ObjectTrial) error {
	n := 0
	for _, o := range all {
		if o.Slot == d.Slot {
			n++
		}
	}
	if n > 1 {
		return nil // reported once by Sync
	}
	if _, ok := m.slots[d.Slot]; !ok {
		return fmt.Errorf("dp_object slot %q: this node has no such slot", d.Slot)
	}
	want, err := m.validateSet(d)
	if err != nil {
		return err
	}
	trial, onTrial := trials[d.Slot]
	if onTrial && (trial.ID == "" || trial.Within <= 0) {
		return fmt.Errorf("dp_object slot %q: a trial needs an ID and a positive deadline", d.Slot)
	}
	held := m.trials[d.Slot]
	if !held.sameAttempt(want, trial, onTrial) {
		held = nil
	}
	if held != nil && held.state != trialPending {
		return m.retryRevertLocked(d.Slot, held)
	}
	// Also for a set the slot runs already: its files are what a restart or a revert
	// loads, and one may have been lost.
	if err := m.storeLocked(d, want); err != nil {
		return err
	}
	if held != nil {
		return nil // the same attempt pushed again: it keeps its deadline
	}
	if !onTrial {
		if sameSet(m.loaded[d.Slot], want) && m.trials[d.Slot] == nil {
			return nil // what runs, perhaps a confirmed trial: keep it confirmable
		}
		if err := m.loadLocked(d, want); err != nil {
			return err
		}
		if tr := m.trials[d.Slot]; tr != nil {
			m.logger.Info("dp_object: a set declared without a trial ends the slot's trial", "slot", d.Slot, "trial", tr.id, "state", tr.state)
		}
		m.dropTrialLocked(d.Slot)
		delete(m.confirmed, d.Slot)
		return nil
	}

	// A new attempt. It reverts to the last set nobody left unconfirmed.
	restore := m.loaded[d.Slot]
	if restore == nil {
		// This process has loaded nothing yet: go back to what the last one had in
		// force, rather than to nothing.
		if set := m.recorded[d.Slot]; set != nil {
			if err := checkFiles(set); err != nil {
				m.logger.Warn("dp_object: the recorded set cannot back a trial", "slot", d.Slot, "error", err)
			} else {
				restore = set
			}
		}
	}
	if tr := m.trials[d.Slot]; tr != nil && tr.state != trialReverted {
		restore = tr.restore
	}
	if err := m.loadLocked(d, want); err != nil {
		return err // the slot runs what it ran; an unresolved trial stays as it was
	}
	m.dropTrialLocked(d.Slot)
	delete(m.confirmed, d.Slot)
	if sameSet(restore, want) {
		// Back to the set the slot ran before: there is nothing to revert to.
		m.confirmed[d.Slot] = trial.ID
		return nil
	}
	tr := &slotTrial{id: trial.ID, set: want, restore: restore, deadline: time.Now().Add(trial.Within)}
	m.trials[d.Slot] = tr
	m.armLocked(d.Slot, tr, trial.Within)
	m.logger.Info("dp_object: slot loaded on trial", "slot", d.Slot, "trial", trial.ID, "confirm_by", tr.deadline)
	return nil
}

// sameAttempt reports whether a push of want is the attempt tr (which may be nil) again.
func (tr *slotTrial) sameAttempt(want map[string]objectFile, trial ObjectTrial, onTrial bool) bool {
	return tr != nil && onTrial && trial.ID == tr.id && sameSet(want, tr.set)
}

// storeLocked writes the files of d (want: resolved) that dir does not hold.
func (m *ObjectManager) storeLocked(d *pb.DesiredObject, want map[string]objectFile) error {
	if err := os.MkdirAll(m.dir, 0o755); err != nil {
		return fmt.Errorf("dp_object slot %q: %w", d.Slot, err)
	}
	for _, f := range d.Files {
		of := want[f.Role]
		if contentLeftOut(f) || m.heldLocked(of) {
			continue
		}
		// Durable: a node that restarts without the control plane loads it again.
		if err := privfile.WriteDurable(of.path, f.Content, 0o644); err != nil {
			return fmt.Errorf("dp_object slot %q: write %s: %w", d.Slot, f.Name, err)
		}
	}
	return nil
}

// loadLocked loads want, whose files are in dir, into the slot, unless it runs them.
func (m *ObjectManager) loadLocked(d *pb.DesiredObject, want map[string]objectFile) error {
	if sameSet(m.loaded[d.Slot], want) {
		return nil
	}
	paths := map[string]string{}
	for role, f := range want {
		paths[role] = f.path
	}
	if err := m.slots[d.Slot].Load(paths); err != nil {
		return fmt.Errorf("dp_object slot %q: load: %w", d.Slot, err)
	}
	m.loaded[d.Slot] = want
	m.logger.Info("dp_object: slot loaded", "slot", d.Slot, "files", len(want))
	return nil
}

// retryRevertLocked answers a re-push of an attempt past its deadline: a failed revert is
// tried again, and a reverted set stays unloaded. That is what the trial asked for and no
// failure of the push, which may be about other slots: Trials reports it.
func (m *ObjectManager) retryRevertLocked(slot string, tr *slotTrial) error {
	if tr.state == trialRevertFailed {
		return m.revertLocked(slot, tr)
	}
	return nil
}

// armLocked (re)starts tr's timer; when it fires, expire reverts the trial.
func (m *ObjectManager) armLocked(slot string, tr *slotTrial, d time.Duration) {
	if tr.stop != nil {
		tr.stop()
	}
	m.timerSeq++
	seq := m.timerSeq
	tr.seq = seq
	tr.stop = m.afterFunc(d, func() { m.expire(slot, seq) })
}

// dropTrialLocked forgets the slot's trial and stops its timer.
func (m *ObjectManager) dropTrialLocked(slot string) {
	if tr := m.trials[slot]; tr != nil && tr.stop != nil {
		tr.stop()
	}
	delete(m.trials, slot)
}

// expire is a trial timer firing: past the deadline, revert an unconfirmed trial.
func (m *ObjectManager) expire(slot string, seq uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	tr := m.trials[slot]
	if tr == nil || tr.seq != seq || tr.state == trialReverted {
		return // confirmed, superseded or dropped since the timer was armed
	}
	if err := m.revertLocked(slot, tr); err != nil {
		return // recorded on the trial and logged
	}
	if m.checkpointed {
		return // the next sync's collect
	}
	if err := m.collectLocked(); err != nil {
		m.logger.Error("dp_object: remove unreferenced files", "error", err)
	}
}

// revertLocked puts the slot back to tr.restore (unloads it if that is nothing).
// On failure the trial set keeps running (ObjectSlot.Load keeps what ran), the
// error is kept for Trials and for the next push of the attempt, and the revert is
// tried again after revertRetry.
func (m *ObjectManager) revertLocked(slot string, tr *slotTrial) error {
	s := m.slots[slot]
	var err error
	if tr.restore == nil {
		err = s.Unload()
	} else {
		paths := map[string]string{}
		for role, f := range tr.restore {
			paths[role] = f.path
		}
		err = s.Load(paths)
	}
	if err != nil {
		first := tr.state != trialRevertFailed
		tr.state = trialRevertFailed
		tr.err = fmt.Errorf("dp_object slot %q: revert of trial %q, unconfirmed since %s: %w",
			slot, tr.id, tr.deadline.Format(time.RFC3339), err)
		m.logger.Error("dp_object: revert failed; retrying", "slot", slot, "trial", tr.id, "retry_in", m.revertRetry, "error", err)
		if first { // not again for every retry
			m.recordRevert(slot, tr.id, err)
		}
		m.armLocked(slot, tr, m.revertRetry)
		return tr.err
	}
	if tr.restore == nil {
		delete(m.loaded, slot)
	} else {
		m.loaded[slot] = tr.restore
	}
	if tr.stop != nil {
		tr.stop() // a retry armed by an earlier failure
	}
	tr.state, tr.restore, tr.err, tr.stop = trialReverted, nil, nil, nil
	m.logger.Warn("dp_object: trial not confirmed by its deadline; reverted", "slot", slot, "trial", tr.id)
	m.recordRevert(slot, tr.id, nil)
	return nil
}

func (m *ObjectManager) recordRevert(slot, trial string, err error) {
	audit.RecordUngated(m.changes, audit.ChangeRecord{Resource: "dp_object", Action: "revert", Key: slot + "/" + trial,
		Cause: "trial not confirmed by its deadline", Err: err})
}

// Confirm keeps the slot's pending trial named id: the set it would revert to is
// no longer kept. Confirming the trial the slot already runs confirmed is a no-op;
// a trial past its deadline can no longer be confirmed.
func (m *ObjectManager) Confirm(slot, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	tr := m.trials[slot]
	if tr == nil || tr.id != id {
		if tr == nil && m.confirmed[slot] == id && id != "" {
			return nil
		}
		if tr != nil {
			return fmt.Errorf("dp_object slot %q: trial %q is %s, not %q", slot, tr.id, tr.state, id)
		}
		return fmt.Errorf("dp_object slot %q: no trial %q to confirm", slot, id)
	}
	if tr.state != trialPending {
		return fmt.Errorf("dp_object slot %q: trial %q is past its deadline (%s)", slot, id, tr.state)
	}
	m.dropTrialLocked(slot)
	m.confirmed[slot] = id
	m.recorded[slot] = m.loaded[slot]
	m.logger.Info("dp_object: trial confirmed", "slot", slot, "trial", id)
	if m.checkpointed {
		return nil
	}
	if err := m.collectLocked(); err != nil {
		// The confirm took effect; the files are removed at the next sync.
		m.logger.Error("dp_object: remove unreferenced files", "error", err)
	}
	return nil
}

// ObjectTrialStatus is one slot's trial as Trials reports it.
type ObjectTrialStatus struct {
	Slot     string
	ID       string
	State    string // "pending", "revert_failed" or "reverted"
	Deadline time.Time
	Err      error // the last revert error ("revert_failed")
}

// Trials reports each slot's unresolved or reverted trial, sorted by slot.
func (m *ObjectManager) Trials() []ObjectTrialStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.trialsLocked()
}

func (m *ObjectManager) trialsLocked() []ObjectTrialStatus {
	var out []ObjectTrialStatus
	for slot, tr := range m.trials {
		out = append(out, ObjectTrialStatus{Slot: slot, ID: tr.id, State: tr.state.String(), Deadline: tr.deadline, Err: tr.err})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Slot < out[j].Slot })
	return out
}

// ConfirmedTrials reports, per slot, the ID of the confirmed trial whose set the
// slot runs (a slot whose set was pushed on trial while it already ran it counts:
// there was nothing to revert to). A plain push of another set clears it.
func (m *ObjectManager) ConfirmedTrials() map[string]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.confirmedLocked()
}

// allTrials is Trials and ConfirmedTrials of one moment: a slot is in one of them at most.
func (m *ObjectManager) allTrials() (trials []ObjectTrialStatus, confirmed map[string]string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.trialsLocked(), m.confirmedLocked()
}

func (m *ObjectManager) confirmedLocked() map[string]string {
	out := make(map[string]string, len(m.confirmed))
	for slot, id := range m.confirmed {
		out[slot] = id
	}
	return out
}

// validateSet checks one load unit and resolves each file's digest and path.
func (m *ObjectManager) validateSet(d *pb.DesiredObject) (map[string]objectFile, error) {
	if len(d.Files) == 0 {
		return nil, fmt.Errorf("dp_object slot %q: no files", d.Slot)
	}
	set := map[string]objectFile{}
	for _, f := range d.Files {
		if f.Role == "" {
			return nil, fmt.Errorf("dp_object slot %q: file %q has no role", d.Slot, f.Name)
		}
		if _, dup := set[f.Role]; dup {
			return nil, fmt.Errorf("dp_object slot %q: role %q given twice", d.Slot, f.Role)
		}
		if !filepath.IsLocal(f.Name) || filepath.Base(f.Name) != f.Name {
			return nil, fmt.Errorf("dp_object slot %q: %q is not a plain file name", d.Slot, f.Name)
		}
		sum := sha256.Sum256(f.Content)
		if f.Digest != "" {
			want, err := parseDigest(f.Digest)
			if err != nil {
				return nil, fmt.Errorf("dp_object slot %q: file %q: %w", d.Slot, f.Name, err)
			}
			if sum != want && !contentLeftOut(f) {
				return nil, fmt.Errorf("dp_object slot %q: file %q: the content received (%d bytes) is %s%x, not %s", d.Slot, f.Name, len(f.Content), digestPrefix, sum, f.Digest)
			}
			sum = want
		}
		set[f.Role] = m.file(f.Name, hex.EncodeToString(sum[:]))
	}
	return set, nil
}

// file is the object called name with content digest sum, in dir.
func (m *ObjectManager) file(name, sum string) objectFile {
	return objectFile{name: name, sum: sum, path: filepath.Join(m.dir, sum[:16]+"-"+name)}
}

// Recorded is, per slot, the set a node that restarts without the control plane
// loads again, sorted by slot and role: the last one that was declared and
// loaded, not counting a set whose trial is unresolved or was reverted (nobody
// confirmed it, and it may be why the node restarted). A slot no longer declared
// has none.
func (m *ObjectManager) Recorded() []AppliedObjectSet {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []AppliedObjectSet
	for slot, set := range m.recorded {
		s := AppliedObjectSet{Slot: slot}
		for role, f := range set {
			s.Files = append(s.Files, AppliedObjectFile{Role: role, Name: f.name, SHA256: f.sum})
		}
		sort.Slice(s.Files, func(i, j int) bool { return s.Files[i].Role < s.Files[j].Role })
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Slot < out[j].Slot })
	return out
}

// seed tells a new manager what an earlier process recorded (sets that passed
// check), so that a sync which cannot replace a set does not remove its files. From
// then on the caller keeps Recorded on disk and calls collect.
func (m *ObjectManager) seed(sets []AppliedObjectSet) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.checkpointed = true
	for _, s := range sets {
		set := map[string]objectFile{}
		for _, f := range s.Files {
			set[f.Role] = m.file(f.Name, f.SHA256)
		}
		m.recorded[s.Slot] = set
	}
}

// restore loads the recorded sets into the slots this process has loaded nothing
// into. A file that is missing or whose content is not the recorded one (a write
// the reboot cut short) refuses its set. A slot whose objects were taken over
// from an earlier run (AdoptedSlot) is left alone: something runs there, with the
// pods' connections on it, and a load by an agent that could not read its state
// back would cut them.
func (m *ObjectManager) restore() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	var errs []error
	for slot, set := range m.recorded {
		if m.loaded[slot] != nil || m.trials[slot] != nil {
			continue // the control plane has pushed to this process
		}
		s, ok := m.slots[slot]
		if !ok {
			errs = append(errs, fmt.Errorf("dp_object slot %q: this node has no such slot", slot))
			continue
		}
		if a, ok := s.(AdoptedSlot); ok && a.Adopted() {
			m.logger.Info("dp_object: slot not restored: it runs what an earlier run left, or a stand-in", "slot", slot)
			continue
		}
		if err := m.restoreSlotLocked(slot, s, set); err != nil {
			errs = append(errs, fmt.Errorf("dp_object slot %q: %w", slot, err))
		}
	}
	return errors.Join(errs...)
}

func (m *ObjectManager) restoreSlotLocked(slot string, s ObjectSlot, set map[string]objectFile) error {
	if err := checkFiles(set); err != nil {
		return err
	}
	paths := map[string]string{}
	for role, f := range set {
		paths[role] = f.path
	}
	if err := s.Load(paths); err != nil {
		return fmt.Errorf("load: %w", err)
	}
	m.loaded[slot] = set
	m.logger.Info("dp_object: slot restored", "slot", slot, "files", len(set))
	return nil
}

// checkFiles reports whether set's files are there with the recorded content.
func checkFiles(set map[string]objectFile) error {
	for _, f := range set {
		if err := checkFile(f); err != nil {
			return err
		}
	}
	return nil
}

func checkFile(f objectFile) error {
	sum, err := fileSum(f.path)
	if err != nil {
		return err
	}
	if hex.EncodeToString(sum[:]) != f.sum {
		return fmt.Errorf("%s: content is not the recorded sha256:%s", f.path, f.sum)
	}
	return nil
}

func sameSet(a, b map[string]objectFile) bool {
	if len(a) != len(b) {
		return false
	}
	for role, f := range a {
		if g, ok := b[role]; !ok || g.name != f.name || g.sum != f.sum {
			return false
		}
	}
	return true
}

// collect removes unreferenced files, for the owner of a checkpointed manager.
func (m *ObjectManager) collect() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.collectLocked()
}

// collectLocked removes every file in dir that no loaded or recorded set and no
// unresolved trial's restore set references — including the files of a set that failed to
// load (the next sync re-sends them).
func (m *ObjectManager) collectLocked() error {
	entries, err := os.ReadDir(m.dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	keep := map[string]bool{}
	for _, set := range m.loaded {
		for _, f := range set {
			keep[filepath.Base(f.path)] = true
		}
	}
	for _, set := range m.recorded {
		for _, f := range set {
			keep[filepath.Base(f.path)] = true
		}
	}
	for _, tr := range m.trials {
		for _, f := range tr.restore {
			keep[filepath.Base(f.path)] = true
		}
	}
	var errs []error
	for _, e := range entries {
		if keep[e.Name()] {
			continue
		}
		if err := os.RemoveAll(filepath.Join(m.dir, e.Name())); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// LoadedItems reports what each slot runs as "<slot>/<role>=<name>@sha256:<12 hex>",
// sorted — the dp_object stat the control plane surfaces per node.
func (m *ObjectManager) LoadedItems() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var items []string
	for slot, set := range m.loaded {
		for role, f := range set {
			items = append(items, slot+"/"+role+"="+f.name+"@sha256:"+f.sum[:12])
		}
	}
	sort.Strings(items)
	return items
}

// newAgentObjects builds the manager for an agent's Hooks: its slots when the Hooks
// offer ObjectSlots, none otherwise (then only an empty SyncObjects succeeds).
func newAgentObjects(dir string, hooks Hooks, logger *slog.Logger) *ObjectManager {
	slots := map[string]ObjectSlot{}
	if s, ok := hooks.(ObjectSlots); ok {
		slots = s.ObjectSlots()
	}
	return NewObjectManager(dir, slots, logger)
}

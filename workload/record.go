package workload

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sort"
	"time"

	"github.com/on-keyday/kscale/internal/privfile"
)

// The restore record is the last desired set the control plane sent, kept in a
// file so a node that restarts while the control plane is out of reach can run
// its containers again (Engine.Restore): after a node reboot nothing runs, and
// without the set the engine would wait for the control plane. The record is not
// authoritative. It is written on every Apply, read only by an engine that has
// not had an Apply yet, and the first Apply replaces what was restored from it.
//
// It holds the whole set, the workload_secret values included, those of
// secret_files too: the files are gone after a reboot (secretfile.go), and a
// container whose secrets could not be resolved would not start until the control
// plane is back. So for a secret_files or image_pull_secret value this record and the rollout record
// (rollout.go) are the copies on the node's disk; an agent that runs with
// restoring turned off keeps neither. The file is private to the agent's user
// (0600) and refused on read when it is not.

// recordVersion is bumped on an incompatible change of the record (of Spec's
// JSON form); a record of another version is not restored.
const recordVersion = 1

type record struct {
	Version int `json:"version"`
	// SavedAt is when the set was last known to be the control plane's: the
	// Apply that brought it, or a later ConfirmRecord.
	SavedAt    time.Time `json:"saved_at"`
	Containers []Spec    `json:"containers"`
	// DatapathSynced: the owner's datapath has been synced with this set
	// (MarkSynced), so what it holds was made from these declarations, if not
	// from all of them (some may not have gone in). False
	// from the Apply that brought the set until then: a datapath that outlives
	// the agent may still hold what the set before this one allowed.
	DatapathSynced bool `json:"datapath_synced,omitempty"`
}

// WithRecord keeps the restore record at path (a file in a directory only the
// agent's user writes to). Without it nothing is recorded and Restore restores
// nothing. Temp files a write left when an earlier process died in it are
// removed: they hold the secrets too.
func WithRecord(path string) Option {
	return func(e *Engine) {
		e.recordPath = path
		privfile.RemoveTemps(path)
	}
}

// writeRecordFile writes the record's file (a test makes it fail).
var writeRecordFile = privfile.WriteDurable

// RemoveRecord deletes the restore record (or the rollout record) at path, for an agent that runs with
// restoring turned off: no copy of the secrets stays on disk.
func RemoveRecord(path string, logger *slog.Logger) {
	removed, err := privfile.Remove(path)
	switch {
	case err != nil:
		logger.Warn("workload: restore disabled; could not remove the restore record", "path", path, "error", err)
	case removed:
		logger.Info("workload: restore disabled; removed the restore record", "path", path)
	}
}

// saveRecordLocked writes the desired set as the restore record, stamped now
// with stamp, else keeping its stamp. A
// failed write is logged, not returned: the set is applied, and failing the
// push would make the control plane retry an applied set. If the record on
// disk then holds another set than the one that runs, restoring it would
// remove and recreate running containers, so it is deleted: a restart restores
// nothing and leaves what runs, as without a record. A record of the same set
// (a ConfirmRecord, or an Apply that changed nothing) stays, with its older
// stamp: it is still what the node runs.
func (e *Engine) saveRecordLocked(stamp bool) {
	if e.recordPath == "" {
		return
	}
	if stamp || e.recordStamp.IsZero() {
		e.recordStamp = e.now().UTC()
	}
	rec := record{Version: recordVersion, SavedAt: e.recordStamp, DatapathSynced: e.recordSynced, Containers: make([]Spec, 0, len(e.desired))}
	for _, s := range e.desired {
		rec.Containers = append(rec.Containers, s)
	}
	sort.Slice(rec.Containers, func(i, j int) bool { return rec.Containers[i].Name < rec.Containers[j].Name })
	data, err := json.MarshalIndent(&rec, "", "  ")
	if err == nil {
		err = writeRecordFile(e.recordPath, data, 0o600)
	}
	if err != nil {
		if recordHolds(e.recordPath, rec.Containers) {
			e.logger.Error("workload: restore record write (the record keeps its older stamp)", "path", e.recordPath, "error", err)
			return
		}
		e.logger.Error("workload: restore record write (the node will not restore this set)", "path", e.recordPath, "error", err)
		if _, err := privfile.Remove(e.recordPath); err != nil {
			e.logger.Error("workload: the restore record on disk is an older set and could not be removed; a restart without the control plane would restore it",
				"path", e.recordPath, "error", err)
		}
	}
}

// recordHolds reports whether the record at path is a usable one of exactly
// the set specs (sorted by name, as saveRecordLocked writes them).
func recordHolds(path string, specs []Spec) bool {
	rec, err := readRecord(path, time.Time{}, 0)
	if err != nil {
		return false
	}
	have, err1 := json.Marshal(rec.Containers)
	want, err2 := json.Marshal(specs)
	return err1 == nil && err2 == nil && bytes.Equal(have, want)
}

// ConfirmRecord stamps the restore record as current. The owner calls it from
// time to time while connection conn to the control plane is up: the control
// plane pushes only on connect and on change, so the set of a long-lived
// connection would otherwise look as old as its last change. It does nothing
// unless the desired set is the one a push on conn brought (PushOrder.Conn).
func (e *Engine) ConfirmRecord(conn uint64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.known || e.restored || e.applied.Conn != conn {
		return
	}
	e.saveRecordLocked(true)
}

// SyncToken names the desired set as it is now. The owner takes it before it
// reads the set's endpoints for a datapath sync, and hands it to MarkSynced.
func (e *Engine) SyncToken() uint64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.recordGen
}

// MarkSynced records that the owner's datapath has been synced with the
// desired set token names: what the datapath holds from then on was made from
// this set's declarations, and nothing an earlier set allowed is left in it.
// The owner calls it also when the datapath could not take all of the set.
// It does nothing when the set has been replaced since the token was taken, or
// is a restored one (the record is not written while restored). The record
// keeps its stamp: a sync says nothing about the control plane.
func (e *Engine) MarkSynced(token uint64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.known || e.restored || token != e.recordGen || e.recordSynced {
		return
	}
	e.recordSynced = true
	e.saveRecordLocked(false)
}

// RestoredSynced reports whether the desired set is a restored one whose
// record says the datapath had been synced with it. Only then is what a
// datapath that outlived the previous agent holds known to come from this
// set's declarations; a set that was recorded but not synced before the agent
// stopped may have withdrawn something the datapath still allows.
func (e *Engine) RestoredSynced() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.restored && e.restoredSynced
}

// readRecord reads and checks the record at path. maxAge refuses one saved
// longer ago than that (0 = no limit). A missing file wraps os.ErrNotExist.
func readRecord(path string, now time.Time, maxAge time.Duration) (*record, error) {
	f, err := privfile.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// A field this build does not know is refused, not dropped: the record of a
	// newer agent may carry a restriction in it.
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	var rec record
	if err := dec.Decode(&rec); err != nil {
		return nil, fmt.Errorf("decode %s: %w", path, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("decode %s: data after the record", path)
	}
	if rec.Version != recordVersion {
		return nil, fmt.Errorf("%s: version %d, want %d", path, rec.Version, recordVersion)
	}
	if rec.SavedAt.IsZero() {
		return nil, fmt.Errorf("%s: no saved_at", path)
	}
	// Both ways: a clock behind SavedAt (no RTC after a reboot) gives a negative
	// age, and a record stamped by a clock far ahead must not live forever.
	age := now.Sub(rec.SavedAt)
	if maxAge > 0 && (age > maxAge || -age > maxAge) {
		return nil, fmt.Errorf("%s: saved at %s, %s from now, beyond the %s limit", path, rec.SavedAt.Format(time.RFC3339), age.Round(time.Second), maxAge)
	}
	seen := map[string]bool{}
	for _, s := range rec.Containers {
		if s.Name == "" || seen[s.Name] {
			return nil, fmt.Errorf("%s: container name %q is empty or repeated", path, s.Name)
		}
		seen[s.Name] = true
	}
	return &rec, nil
}

// Restore makes the restore record the desired set and converges once, unless
// an Apply has already arrived (the control plane is in charge) or there is no
// usable record. The owner calls it once, when the control plane has sent
// nothing for long enough after startup. It reports whether the record became
// the desired set. The error is why a record was not used (logged here too:
// too old, another version, unreadable), or what the converge could not do.
// After a restore Converge keeps reconciling to the restored set, so what the
// runtime could not do yet (it may come up after the agent) is retried.
//
// The record is not written and its stamp not moved: restoring again after
// another restart does not extend its life.
func (e *Engine) Restore(ctx context.Context, maxAge time.Duration) (bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.known || e.recordPath == "" {
		return false, nil
	}
	rec, err := readRecord(e.recordPath, e.now(), maxAge)
	if errors.Is(err, os.ErrNotExist) {
		e.logger.Info("workload: no desired set from the control plane and no restore record; nothing restored", "path", e.recordPath)
		return false, nil
	}
	if err != nil {
		e.logger.Warn("workload: no desired set from the control plane, and the restore record is not used; managed containers are left as they are",
			"error", err)
		return false, err
	}
	e.logger.Warn("workload: no desired set from the control plane; restoring the last one it sent, until it sends one",
		"path", e.recordPath, "saved_at", rec.SavedAt, "containers", len(rec.Containers))
	next := make(map[string]Spec, len(rec.Containers))
	for _, s := range rec.Containers {
		next[s.Name] = s
	}
	e.desired = next
	e.known = true
	e.restored = true
	e.restoredSynced = rec.DatapathSynced
	return true, e.convergeLocked(ctx)
}

// Restored reports whether the desired set is the restore record's, not yet
// replaced by the control plane's.
func (e *Engine) Restored() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.restored
}

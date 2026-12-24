// Package desiredstate persists the control plane's declarative desired state across
// restarts. Every declarative resource's store is in-memory only; without this a CP
// restart drops all desired state (vip/secret/router_config/...), blanking `* list`,
// breaking drift detection, and leaving the fleet un-reconciled until a human re-applies
// (see notes/ai/2026_06_30_desired_state_persistence.md).
//
// The whole snapshot is written to ONE encrypted file (file.go), under a key of its own:
// not the CA secret, since a CA is replaced for other reasons than the desired state is.
// The desired state carries write-only secrets — secret VALUES, router
// passwords, dns api_tokens — that must round-trip verbatim and must not sit on disk in
// plaintext. Each store serializes its OWN internal state via Snapshot/Restore, so those
// write-only fields are captured by construction.
//
// # Versions of the control plane sharing one file
//
// A control plane rolled back to an older binary reads a file a newer one wrote. What it
// does not know is kept, not dropped:
//
//   - a resource no store is registered for is written back as it was read;
//   - a field a store's Restore does not read (a member of a JSON object in the file
//     that the store's snapshot right after Restore lacks) is written back too, into the
//     same object, as long as that object is still there: deleting an entry drops its
//     unknown fields (also when an entry of the same name is created later), changing
//     it keeps them. An array the older binary changed is written as that binary has
//     it, and the unknown fields inside its elements are lost (logged).
//
// The older binary does not act on what it keeps: an unknown resource is not
// reconciled, and an entry is reconciled without its unknown fields until the newer
// binary is back. Load logs the names (never the values) of what it keeps.
//
// The rule for a change to what a store persists:
//
//   - Adding a resource, or adding a field that an older binary may ignore (it
//     reconciles the entry as if the field were not set), needs nothing more: the older
//     binary keeps it, and the newer one finds it again after an upgrade.
//   - Anything an older binary would misread — renaming a field, changing its type or
//     meaning, a field whose absence would make the older binary do harm — must bump
//     FormatVersion. A binary refuses to load a file in a newer format (the CP does not
//     start, and the file is not touched), so a rollback past the bump must not happen:
//     the rollout's rollback target must be a binary that reads the new format.
//
// The encryption has a version too, in the file's header (file.go). A control plane from
// before it cannot decrypt the file and does not start: docs/desired-state-key.md says how
// to go back to one.
//
// # When a change is on disk
//
// Run writes the snapshot on a ticker, so a change can be lost if the process stops
// before the next tick. A caller that must not report a change as done before it is on
// disk calls Flush after making it: Flush returns once a save that started after the
// call has written the file (or found it already holds that state). Flushes that wait
// at the same time share one save (group commit): one snapshot, one encryption, one
// fsync, however many changes it carries.
//
// Keeping and refusing work only in a binary that has them. A binary built before them drops what it
// does not know on its first save, and does not read the format marker: it loads a file
// in a newer format as if it were its own. A rollback past a FormatVersion bump is unsafe
// to such a binary as well.
package desiredstate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strconv"
	"sync"
	"time"

	castorage "github.com/on-keyday/kscale/ca/storage"
)

// FormatVersion is the format of the desired-state file this binary writes and the
// newest it reads. Bump it only for a change an older binary would misread (see the
// package doc); additive changes keep it. A file without the marker is format 1.
const FormatVersion = 1

// formatKey holds FormatVersion in the file, beside the resources. A resource name is
// a snake_case identifier, so it cannot collide.
const formatKey = "$format"

// maxLoggedUnknown bounds how many unknown field paths one log line lists.
const maxLoggedUnknown = 20

// Store is a declarative resource's desired-state backing. Snapshot returns its full
// internal state (including write-only fields) as JSON; Restore replays such a snapshot.
// Both must be safe against concurrent Apply/Delete (lock the store's own mutex).
type Store interface {
	Snapshot() (json.RawMessage, error)
	Restore(json.RawMessage) error
}

// Pruner is a Store whose Restore leaves out entries on purpose. Prune returns raw
// without them. Load calls it just before Restore (so after the Restore of every store
// registered earlier) and takes its result as what the file holds: what Restore leaves
// out would otherwise count as a field this binary does not know, and be written back
// on every save.
type Pruner interface {
	Prune(raw json.RawMessage) (json.RawMessage, error)
}

// Restamper is a Store whose Restore may give entries a value that the file lacks and
// that has to be the same after the next restart: an object revision, which a client may
// hold as a precondition. Restamped reports, after Restore, whether it did; the next
// save then writes the file though nobody changed the state.
type Restamper interface {
	Restamped() bool
}

type entry struct {
	name  string
	store Store
}

// carried is a registered resource whose loaded form has fields its store does not
// know: the loaded form and the store's snapshot just after Restore (see merge).
type carried struct {
	loaded, restored json.RawMessage
}

// Manager persists a set of registered stores to one encrypted file.
type Manager struct {
	path     string
	keys     Keys
	logger   *slog.Logger
	entries  []entry
	lastHash [32]byte

	// snapMu makes snapshot safe to call from Snapshot while Run saves: it updates
	// carry and lostLogged.
	snapMu sync.Mutex

	// What Load read and no store understands, to write back (see the package doc).
	unknownResources map[string]json.RawMessage
	carry            map[string]carried
	lostLogged       map[string]bool

	// rekey: the file Load read is not encrypted with keys.Current; the next save writes it
	// even if the state is unchanged.
	rekey bool

	// writeFile writes the encrypted file (replaced in tests).
	writeFile func(path string, data, key []byte) error

	// Flush requests waiting for a save (see Flush and Run).
	flushMu sync.Mutex
	pending []chan error // each receives the result of the save that covers it
	stopped bool         // Run has taken its last batch: Flush fails at once
	kick    chan struct{}
}

// ErrStopped is returned by Flush once Run has ended (the control plane is stopping):
// no save will come that could cover the change.
var ErrStopped = errors.New("desired state persistence has stopped")

// NewManager persists to path, encrypted with keys.Current.
func NewManager(path string, keys Keys, logger *slog.Logger) *Manager {
	return &Manager{
		path: path, keys: keys, logger: logger,
		writeFile: writeFile,
		kick:      make(chan struct{}, 1),
	}
}

// Register adds a store under a resource name (the snapshot's key). Stores are
// restored in the order they are registered.
func (m *Manager) Register(name string, s Store) {
	m.entries = append(m.entries, entry{name: name, store: s})
}

// snapshot builds the combined {resource: store-snapshot} JSON, with what Load read
// and no store knows put back. Deterministic (json.Marshal sorts map keys) so an
// unchanged state hashes identically.
func (m *Manager) snapshot() ([]byte, error) {
	m.snapMu.Lock()
	defer m.snapMu.Unlock()
	out := make(map[string]json.RawMessage, len(m.entries)+len(m.unknownResources)+1)
	maps.Copy(out, m.unknownResources)
	for _, e := range m.entries {
		raw, err := e.store.Snapshot()
		if err != nil {
			return nil, fmt.Errorf("snapshot %s: %w", e.name, err)
		}
		if c, ok := m.carry[e.name]; ok {
			if raw, err = compact(raw); err != nil {
				return nil, fmt.Errorf("snapshot %s: %w", e.name, err)
			}
			var lost []string
			merged, _, err := merge(c.loaded, c.restored, raw, e.name, &lost)
			if err != nil {
				return nil, fmt.Errorf("snapshot %s: keep unknown fields: %w", e.name, err)
			}
			m.logLost(lost)
			// Continue from what is written now: an entry deleted (or a list
			// changed) loses its unknown fields for good, and an entry created
			// again under the same name does not get them back.
			var left []string
			collectUnknown(merged, raw, e.name, &left)
			if len(left) == 0 {
				delete(m.carry, e.name)
			} else {
				m.carry[e.name] = carried{loaded: merged, restored: raw}
			}
			raw = merged
		}
		out[e.name] = raw
	}
	out[formatKey] = json.RawMessage(strconv.Itoa(FormatVersion))
	return json.Marshal(out)
}

// Snapshot returns the desired state as it is now, in the form the file holds before it is
// encrypted: secrets in the clear, and changes the next save has yet to write included.
// It may be called while Run runs, but not during Load. Each store is read under its own
// lock, one after the other, as for a save.
func (m *Manager) Snapshot() ([]byte, error) { return m.snapshot() }

// ResourceDigests returns the sha256 (hex) of each resource's part of a snapshot, without
// the format marker.
func ResourceDigests(snapshot []byte) (map[string]string, error) {
	var blob map[string]json.RawMessage
	if err := json.Unmarshal(snapshot, &blob); err != nil {
		return nil, err
	}
	delete(blob, formatKey)
	out := make(map[string]string, len(blob))
	for name, raw := range blob {
		sum := sha256.Sum256(raw)
		out[name] = hex.EncodeToString(sum[:])
	}
	return out, nil
}

// logLost logs, once per path, unknown fields a change by this binary dropped.
func (m *Manager) logLost(paths []string) {
	for _, p := range paths {
		if m.lostLogged[p] {
			continue
		}
		if m.lostLogged == nil {
			m.lostLogged = map[string]bool{}
		}
		m.lostLogged[p] = true
		m.logger.Warn("desired state: a change by this control plane replaced a value holding fields it does not know; those fields are lost",
			"path", p, "file", m.path)
	}
}

// Load decrypts the persisted desired state and restores it into every registered
// store. A missing file is not an error (first boot); a path that is there but leads to
// nothing is (castorage.NotThere: a link to a place that is not mounted yet). Must run
// before serving so the reconcile loops push the restored desired as nodes connect. A file
// in a format newer than FormatVersion is an error, and nothing is restored.
func (m *Manager) Load() error {
	data, current, err := ReadFile(m.path, m.keys)
	if err != nil {
		if err := castorage.NotThere(m.path, err); err != nil {
			return fmt.Errorf("load desired state %s: %w", m.path, err)
		}
		return nil // first boot: there is no desired state to restore
	}
	var blob map[string]json.RawMessage
	if err := json.Unmarshal(data, &blob); err != nil {
		return fmt.Errorf("parse desired state %s: %w", m.path, err)
	}
	if raw, ok := blob[formatKey]; ok {
		var v int
		if err := json.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("parse desired state %s: %s: %w", m.path, formatKey, err)
		}
		if v > FormatVersion {
			return fmt.Errorf("desired state %s is in format %d, and this control plane reads formats up to %d: "+
				"a newer control plane wrote it in a form this one would misread; run a control plane that reads format %d "+
				"(the file is left as it is)", m.path, v, FormatVersion, v)
		}
		delete(blob, formatKey)
	}
	for name, raw := range blob {
		c, err := compact(raw)
		if err != nil {
			return fmt.Errorf("parse desired state %s: %s: %w", m.path, name, err)
		}
		blob[name] = c
	}
	restored := 0
	pruned := false
	registered := make(map[string]bool, len(m.entries))
	for _, e := range m.entries {
		registered[e.name] = true
		raw, ok := blob[e.name]
		if !ok {
			continue
		}
		if p, ok := e.store.(Pruner); ok {
			kept, err := p.Prune(raw)
			if err == nil {
				kept, err = compact(kept)
			}
			if err != nil {
				return fmt.Errorf("restore %s: prune: %w", e.name, err)
			}
			if !bytes.Equal(kept, raw) {
				raw, blob[e.name], pruned = kept, kept, true
			}
		}
		if err := e.store.Restore(raw); err != nil {
			return fmt.Errorf("restore %s: %w", e.name, err)
		}
		restored++
	}
	restamped := false
	for _, e := range m.entries {
		if r, ok := e.store.(Restamper); ok && r.Restamped() {
			restamped = true
		}
	}
	// After every Restore: a store may read another's restored state.
	m.unknownResources, m.carry = nil, nil
	var unknownFields []string
	for _, e := range m.entries {
		raw, ok := blob[e.name]
		if !ok {
			continue
		}
		snap, err := e.store.Snapshot()
		if err == nil {
			snap, err = compact(snap)
		}
		if err != nil {
			// Not fatal (save reports it); nothing to compare the file with.
			m.logger.Error("desired state: snapshot after restore failed; fields this control plane does not know are not kept",
				"resource", e.name, "error", err)
			continue
		}
		n := len(unknownFields)
		collectUnknown(raw, snap, e.name, &unknownFields)
		if len(unknownFields) > n {
			if m.carry == nil {
				m.carry = map[string]carried{}
			}
			m.carry[e.name] = carried{loaded: raw, restored: snap}
		}
	}
	for name, raw := range blob {
		if !registered[name] {
			if m.unknownResources == nil {
				m.unknownResources = map[string]json.RawMessage{}
			}
			m.unknownResources[name] = raw
		}
	}
	if len(m.unknownResources) > 0 || len(unknownFields) > 0 {
		logged := unknownFields
		if len(logged) > maxLoggedUnknown {
			logged = logged[:maxLoggedUnknown]
		}
		m.logger.Warn("desired state holds resources and fields this control plane does not know (written by a newer one): "+
			"they are kept in the file and written back, but not reconciled",
			"path", m.path,
			"unknown_resources", slices.Sorted(maps.Keys(m.unknownResources)),
			"unknown_fields", logged, "unknown_fields_total", len(unknownFields))
	}
	// Anchor lastHash to what save would write now (not the file bytes): an unchanged
	// state writes nothing, even when the file's bytes differ from it (an older form a
	// Restore converts, a file written before the format marker). Not after a Prune: the
	// next save must take what it left out from the file. Nor after a Restore that gave
	// entries values to keep (Restamper), nor when the file has another key than the
	// current one.
	m.rekey = !current
	if current && len(m.keys.Old) > 0 {
		// The process that wrote it may have ended before it said so.
		m.logCurrentKey()
	}
	if cur, err := m.snapshot(); err == nil && !pruned && !restamped && current {
		m.lastHash = sha256.Sum256(cur)
	}
	m.logger.Info("restored desired state", "resources", restored, "path", m.path)
	return nil
}

// save snapshots all stores and, only if the combined state changed since the last
// write, encrypts it to disk.
func (m *Manager) save() error {
	data, err := m.snapshot()
	if err != nil {
		return err
	}
	h := sha256.Sum256(data)
	if h == m.lastHash {
		return nil
	}
	if err := m.writeFile(m.path, data, m.keys.Current.Secret); err != nil {
		// The write may have replaced the file before failing (the rename went through,
		// the directory sync did not): what is on disk is no longer known, so the next
		// save writes whatever the state is, even if it is back at lastHash.
		m.lastHash = [32]byte{}
		return fmt.Errorf("save desired state %s: %w", m.path, err)
	}
	m.lastHash = h
	if m.rekey {
		m.rekey = false
		m.logCurrentKey()
	}
	return nil
}

// logCurrentKey tells the operator that the old keys can go (docs/desired-state-key.md
// quotes it), so only once the file on disk is known to be under the current one.
func (m *Manager) logCurrentKey() {
	m.logger.Info("the desired state is encrypted with the current key; no older one is needed for it",
		"path", m.path, "key", m.keys.Current.String())
}

// Run persists the desired state: on a ticker, and whenever a Flush waits. It writes
// only when the combined snapshot changed (an idle CP does no disk I/O). A final save
// runs when ctx is cancelled; after that, Flush returns ErrStopped. Run must be called
// once per Manager, after Load.
func (m *Manager) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	// If a save panics, Flush calls still waiting get errSavePanicked and later ones
	// ErrStopped, instead of waiting until their ctx ends.
	defer m.stop(errSavePanicked)
	for {
		select {
		case <-ctx.Done():
			if err := m.saveFor(m.takePending(true)); err != nil {
				m.logger.Error("desired state final save failed", "error", err)
			}
			return
		case <-t.C:
			m.saveBatch()
		case <-m.kick:
			m.saveBatch()
		}
	}
}

// saveBatch saves once for every Flush waiting now. The batch is taken before the
// snapshot, so the snapshot holds every change made before those Flush calls; a Flush
// that comes in during the save waits for the next one.
func (m *Manager) saveBatch() {
	batch := m.takePending(false)
	if err := m.saveFor(batch); err != nil {
		m.logger.Error("desired state save failed", "error", err, "waiting", len(batch))
	}
}

// saveFor saves and gives the result to batch, also when the save panics.
func (m *Manager) saveFor(batch []chan error) (err error) {
	err = errSavePanicked
	defer func() { deliver(batch, err) }()
	err = m.save()
	return err
}

var errSavePanicked = errors.New("desired state save panicked")

// takePending removes and returns the waiting Flush requests; with last, later Flush
// calls fail with ErrStopped.
func (m *Manager) takePending(last bool) []chan error {
	m.flushMu.Lock()
	defer m.flushMu.Unlock()
	batch := m.pending
	m.pending = nil
	if last {
		m.stopped = true
	}
	return batch
}

// stop fails whatever still waits once Run has returned (normally nothing).
func (m *Manager) stop(err error) {
	deliver(m.takePending(true), err)
}

func deliver(batch []chan error, err error) {
	for _, ch := range batch {
		ch <- err // buffered: a waiter that gave up does not block the save
	}
}

// Flush returns once the desired state as it is at the call is on disk: a save that
// started after the call wrote it, or found the file already holding it. Call it after
// a change, before reporting the change as done. Concurrent Flush calls share a save.
//
// It returns the save's error, ctx's error if ctx ends first, or ErrStopped after Run
// has ended. An error does not undo the change: it stays in memory, and a later save
// (the ticker's, another Flush's) may still write it. The caller can only report the
// change as not known to be durable.
//
// Flush waits for Run: called before Run starts, it waits until Run does. Call it after
// releasing every lock a store's Snapshot takes (the store's own mutex), and never from
// the goroutine Run runs on: Run is what runs the save, and the save snapshots the
// stores under those locks, so a Flush that waits while one is held never gets its save,
// and the ticker's saves for every resource stall with it. Pass a ctx with a deadline:
// with none, a Flush whose save never comes (Run never started, or a lock held as just
// described) never returns.
func (m *Manager) Flush(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	ch := make(chan error, 1)
	m.flushMu.Lock()
	if m.stopped {
		m.flushMu.Unlock()
		return ErrStopped
	}
	m.pending = append(m.pending, ch)
	m.flushMu.Unlock()
	select {
	case m.kick <- struct{}{}:
	default: // a save is already asked for; it takes this request too
	}
	select {
	case err := <-ch:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

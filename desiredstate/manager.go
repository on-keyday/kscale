// Package desiredstate persists the control plane's declarative desired state across
// restarts. Every declarative resource's store is in-memory only; without this a CP
// restart drops all desired state (vip/secret/router_config/...), blanking `* list`,
// breaking drift detection, and leaving the fleet un-reconciled until a human re-applies
// (see notes/ai/2026_06_30_desired_state_persistence.md).
//
// The whole snapshot is written to ONE encrypted file (castorage AES, keyed by the CA
// secret): the desired state carries write-only secrets — secret VALUES, router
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
// Keeping and refusing work only in a binary that has them. A binary built before them drops what it
// does not know on its first save, and does not read the format marker: it loads a file
// in a newer format as if it were its own. A rollback past a FormatVersion bump is unsafe
// to such a binary as well.
package desiredstate

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"slices"
	"strconv"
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
	key      []byte
	logger   *slog.Logger
	entries  []entry
	lastHash [32]byte

	// What Load read and no store understands, to write back (see the package doc).
	unknownResources map[string]json.RawMessage
	carry            map[string]carried
	lostLogged       map[string]bool
}

// NewManager persists to path, encrypted with key (the CA secret).
func NewManager(path string, key []byte, logger *slog.Logger) *Manager {
	return &Manager{path: path, key: key, logger: logger}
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
// store. A missing file is not an error (first boot). Must run before serving so the
// reconcile loops push the restored desired as nodes connect. A file in a format newer
// than FormatVersion is an error, and nothing is restored.
func (m *Manager) Load() error {
	if _, err := os.Stat(m.path); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	data, err := castorage.LoadAESEncryptedDataFromFile(m.path, m.key)
	if err != nil {
		return fmt.Errorf("load desired state %s: %w", m.path, err)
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
	registered := make(map[string]bool, len(m.entries))
	for _, e := range m.entries {
		registered[e.name] = true
		raw, ok := blob[e.name]
		if !ok {
			continue
		}
		if err := e.store.Restore(raw); err != nil {
			return fmt.Errorf("restore %s: %w", e.name, err)
		}
		restored++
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
	// Restore converts, a file written before the format marker).
	if cur, err := m.snapshot(); err == nil {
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
	if err := castorage.SaveAESEncryptedDataToFile(m.path, data, m.key); err != nil {
		return fmt.Errorf("save desired state %s: %w", m.path, err)
	}
	m.lastHash = h
	return nil
}

// Run persists the desired state on a ticker, writing only when the combined snapshot
// changed (an idle CP does no disk I/O). A final save runs when ctx is cancelled.
func (m *Manager) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			if err := m.save(); err != nil {
				m.logger.Error("desired state final save failed", "error", err)
			}
			return
		case <-t.C:
			if err := m.save(); err != nil {
				m.logger.Error("desired state save failed", "error", err)
			}
		}
	}
}

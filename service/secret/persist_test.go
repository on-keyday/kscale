package secret

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/desiredstate"
)

// TestPersistRoundTripRawBytes reproduces the 2026-07-07 reconcile failure: a
// generated secret is raw HKDF output (not UTF-8); the persisted form must bring it
// back byte-identical across a control-plane restart. The old string-typed form let
// json.Marshal substitute U+FFFD for invalid sequences, changing the key length.
func TestPersistRoundTripRawBytes(t *testing.T) {
	// Deliberately invalid UTF-8: lone continuation / overlong / 0xff bytes.
	raw := string([]byte{0x80, 0xff, 0xc0, 0x00, 0x01, 0xfe, 0x9f, 0xa2, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88})
	s := NewStore()
	if _, err := s.ensure("quic-lb-key", raw); err != nil {
		t.Fatal(err)
	}

	snap, err := s.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	restored := NewStore()
	if err := restored.Restore(snap); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	got := restored.byName["quic-lb-key"]
	if got.value != raw {
		t.Fatalf("value corrupted across roundtrip: %d bytes, want %d", len(got.value), len(raw))
	}
	if got.length != 16 {
		t.Fatalf("length = %d, want 16", got.length)
	}
}

// TestRestoreLegacyStringForm: a pre-fix snapshot stored the value as a JSON string;
// Restore must load it (verbatim) rather than failing the whole desired-state file.
func TestRestoreLegacyStringForm(t *testing.T) {
	legacy := json.RawMessage(`{"quic-lb-key":{"value":"legacy-value","length":16}}`)
	s := NewStore()
	if err := s.Restore(legacy); err != nil {
		t.Fatalf("Restore legacy form: %v", err)
	}
	if got := s.byName["quic-lb-key"].value; got != "legacy-value" {
		t.Fatalf("legacy value = %q", got)
	}
}

// TestGenerateSecretLength: 0 defaults to the AES-128 length, anything except 16 is
// rejected (the dataplane consumers hard-require 16 bytes; the old 32-byte default
// was refused by every node).
func TestGenerateSecretLength(t *testing.T) {
	v, err := generateSecret(0)
	if err != nil || len(v) != quicLBSecretLen {
		t.Fatalf("generateSecret(0) = %d bytes, err %v; want %d", len(v), err, quicLBSecretLen)
	}
	v, err = generateSecret(16)
	if err != nil || len(v) != 16 {
		t.Fatalf("generateSecret(16) = %d bytes, err %v", len(v), err)
	}
	if _, err := generateSecret(32); err == nil {
		t.Fatal("generateSecret(32) should be rejected (AES-128 only)")
	}
}

func mustApply(t *testing.T, s *Store, name string) {
	t.Helper()
	apply(t, &Handlers{Store: s}, name)
}

// manager persists s as the control plane does, to path.
func manager(t *testing.T, path string, s *Store) *desiredstate.Manager {
	t.Helper()
	m := desiredstate.NewManager(path, desiredstate.Keys{Current: desiredstate.Key{Secret: bytes.Repeat([]byte{1}, 32), Source: "test"}}, slog.New(slog.DiscardHandler))
	m.Register("secret", s)
	m.Register("secret_config_id_cursor", CursorPersist{Store: s})
	if err := m.Load(); err != nil {
		t.Fatalf("the control plane does not start: %v", err)
	}
	return m
}

// save writes the state as the control plane does when it stops.
func save(t *testing.T, m *desiredstate.Manager) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	m.Run(ctx, time.Hour)
}

// restart returns the store of a control plane started from s's state.
func restart(t *testing.T, s *Store) *Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), "desired.dat")
	old := manager(t, path, s) // no file yet: s stays as it is
	save(t, old)
	r := NewStore()
	manager(t, path, r)
	return r
}

func key(b byte) string { return string(bytes.Repeat([]byte{b}, quicLBSecretLen)) }

// legacySecrets is a snapshot from before config IDs with n secrets: s0, s1, ... with
// ascending values, so the last is the active one.
func legacySecrets(t *testing.T, n int) json.RawMessage {
	t.Helper()
	m := map[string]map[string]any{}
	for i := range n {
		m[fmt.Sprintf("s%d", i)] = map[string]any{"value": []byte(key(byte(i + 1))), "length": 16}
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// TestRestoreMoreSecretsThanConfigIDs: the control plane starts, the newest seven are
// sent, the others are kept and named, and deleting secrets makes room, across restarts.
func TestRestoreMoreSecretsThanConfigIDs(t *testing.T) {
	s := NewStore()
	if err := s.Restore(legacySecrets(t, 9)); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		all, active := byID(t, s)
		if len(all) != MaxConfigID+1 || string(active.Key) != key(9) {
			t.Fatalf("%d configs, active %x", len(all), active.Key)
		}
		if got := s.WithoutConfigID(); !slices.Equal(got, []string{"s0", "s1"}) {
			t.Fatalf("without a config ID: %v, want the two oldest", got)
		}
		want := s.Desired()
		s = restart(t, s)
		if !reflect.DeepEqual(s.Desired(), want) {
			t.Fatal("a restart changed the configs")
		}
	}
	h := &Handlers{Store: s}
	list, err := h.List(t.Context(), nil)
	if err != nil || len(list.Items) != 9 {
		t.Fatalf("list: %+v, %v", list, err)
	}
	if _, err := s.ensure("s0", key(99)); err == nil || !strings.Contains(err.Error(), "not in use") {
		t.Fatalf("re-apply of a secret no node gets: %v", err)
	}
	if _, err := s.ensure("new", key(99)); err == nil || !strings.Contains(err.Error(), "delete 3 ") || !strings.Contains(err.Error(), `"s0"`) {
		t.Fatalf("a tenth secret: %v", err)
	}
	// Deleting the active one: the next newest is active, and s1 gets the freed ID.
	s.del("s8")
	if all, active := byID(t, s); len(all) != MaxConfigID+1 || string(active.Key) != key(8) || s.byName["s1"].value != key(2) {
		t.Fatalf("after deleting the active one: %d configs, active %x", len(all), active.Key)
	}
	if got := s.WithoutConfigID(); !slices.Equal(got, []string{"s0"}) {
		t.Fatalf("without a config ID: %v, want s0", got)
	}
	s.del("s0")
	s.del("s1")
	mustApply(t, s, "new")
	if all, active := byID(t, s); len(all) != MaxConfigID+1 || active.ConfigID != s.byName["new"].configID {
		t.Fatal("the new secret is not the active one of seven")
	}
}

// TestRestoreNewestWithoutConfigID: an older control plane, which does not know config
// IDs but writes them back, made an eighth secret. It is the newest, so it takes the ID of
// the oldest; the state then written must load again, though the file had that ID recorded.
func TestRestoreNewestWithoutConfigID(t *testing.T) {
	m := map[string]map[string]any{"new": {"value": []byte(key(50)), "length": 16}}
	for i := range MaxConfigID + 1 {
		m[fmt.Sprintf("s%d", i)] = map[string]any{"value": []byte(key(byte(100 + i))), "length": 16, "config_id": i, "seq": i + 1}
	}
	secrets, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "desired.dat")
	first := desiredstate.NewManager(path, desiredstate.Keys{Current: desiredstate.Key{Secret: bytes.Repeat([]byte{1}, 32), Source: "test"}}, slog.New(slog.DiscardHandler))
	first.Register("secret", rawStore(secrets))
	save(t, first)
	for range 3 {
		s := NewStore()
		mgr := manager(t, path, s)
		if _, active := byID(t, s); string(active.Key) != key(50) || active.ConfigID != 0 {
			t.Fatalf("active config %d, key %x", active.ConfigID, active.Key)
		}
		if got := s.WithoutConfigID(); !slices.Equal(got, []string{"s0"}) {
			t.Fatalf("without a config ID: %v, want s0", got)
		}
		// The ID that the file has for s0 is not carried along as an unknown field.
		snap, err := mgr.Snapshot()
		if err != nil {
			t.Fatal(err)
		}
		var file struct {
			Secret map[string]persistedSecret `json:"secret"`
		}
		if err := json.Unmarshal(snap, &file); err != nil {
			t.Fatal(err)
		}
		if id := file.Secret["s0"].ConfigID; id != nil {
			t.Fatalf("the file still gives s0 the config ID %d", *id)
		}
		s.seq++ // a change, so that the save writes the file
		save(t, mgr)
	}
}

// rawStore is a store whose snapshot is what an older control plane left.
type rawStore json.RawMessage

func (r rawStore) Snapshot() (json.RawMessage, error) { return json.RawMessage(r), nil }
func (rawStore) Restore(json.RawMessage) error        { return nil }

// TestRestoreLegacyUnusableIsNotActive: the nodes refused a value of another length, so
// they hold the largest of the others.
func TestRestoreLegacyUnusableIsNotActive(t *testing.T) {
	raw, err := json.Marshal(map[string]map[string]any{
		"bad": {"value": "\uFFFD\uFFFD", "length": 16}, "good": {"value": []byte(key(1)), "length": 16},
	})
	if err != nil {
		t.Fatal(err)
	}
	s := NewStore()
	if err := s.Restore(raw); err != nil {
		t.Fatal(err)
	}
	if _, active := byID(t, s); string(active.Key) != key(1) {
		t.Fatalf("active key %x", active.Key)
	}
}

// TestRestoreEqualSeqs: with one seq in several entries, every restore has the same
// active one, and the next secret is newer than all.
func TestRestoreEqualSeqs(t *testing.T) {
	m := map[string]map[string]any{}
	for i, n := range []string{"a", "b", "c", "d"} {
		m[n] = map[string]any{"value": []byte(key(byte(9 - i))), "length": 16, "config_id": i, "seq": 5}
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	for range 20 {
		s := NewStore()
		if err := s.Restore(raw); err != nil {
			t.Fatal(err)
		}
		seqs := map[uint64]bool{}
		for _, e := range s.byName {
			seqs[e.seq] = true
		}
		if _, active := byID(t, s); active.ConfigID != 3 || len(seqs) != 4 {
			t.Fatalf("active config %d, want d's; %d distinct seqs", active.ConfigID, len(seqs))
		}
		mustApply(t, s, "a2")
		if _, active := byID(t, s); active.ConfigID != s.byName["a2"].configID {
			t.Fatal("the new secret is not the active one")
		}
	}
}

// TestFreedIDNotReusedAfterRestart is TestFreedIDNotReusedAtOnce with a restart between.
func TestFreedIDNotReusedAfterRestart(t *testing.T) {
	s := NewStore()
	mustApply(t, s, "a")
	mustApply(t, s, "b")
	freed := s.byName["b"].configID
	s.del("b")
	s = restart(t, s)
	mustApply(t, s, "c")
	if got := s.byName["c"].configID; got == freed {
		t.Fatalf("c got the just-freed config ID %d", got)
	}
}

// TestCursorRestoreIgnoresUnusable: a cursor out of range, or from before secrets that an
// older control plane made, leaves the one derived from the active secret.
func TestCursorRestoreIgnoresUnusable(t *testing.T) {
	old := NewStore()
	mustApply(t, old, "a")
	mustApply(t, old, "b")
	snap, err := old.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{`{"next":7,"seq":9}`, `{"next":300,"seq":9}`, `{"next":-1,"seq":9}`, `[]`, `{"next":5,"seq":1}`} {
		s := NewStore()
		if err := s.Restore(snap); err != nil {
			t.Fatal(err)
		}
		if err := (CursorPersist{Store: s}).Restore(json.RawMessage(raw)); err != nil {
			t.Fatal(err)
		}
		if s.next != 2 || s.seq != 2 {
			t.Fatalf("%s: next %d, seq %d", raw, s.next, s.seq)
		}
	}
}

package agentmemory

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/on-keyday/kscale/desiredstate"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

type applyArgs = pbaccess.ResourceAgentMemoryActionApplyArgsDTO

func mustGet(t *testing.T, h *Handlers, name string) *pbaccess.ResourceAgentMemoryActionGetResponseDTO {
	t.Helper()
	got, err := h.Get(context.Background(), &pbaccess.ResourceAgentMemoryActionGetArgsDTO{Name: name})
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// Every apply stamps a fresh, larger revision, returned by apply/get/list; a write
// conditional on a stale revision (or on absence of an existing entry) conflicts and
// changes nothing; an unconditional apply still overwrites (last writer wins).
func TestApplyPrecondition(t *testing.T) {
	ctx := context.Background()
	h := New()

	r1, err := h.Apply(ctx, &applyArgs{Name: "agent/a", Text: "one", ExpectAbsent: true})
	if err != nil {
		t.Fatalf("create of an absent entry: %v", err)
	}
	if r1.Revision == 0 {
		t.Fatal("apply returned revision 0")
	}
	if got := mustGet(t, h, "agent/a"); got.Revision != r1.Revision {
		t.Fatalf("get revision %d, apply said %d", got.Revision, r1.Revision)
	}
	if _, err := h.Apply(ctx, &applyArgs{Name: "agent/a", Text: "dup", ExpectAbsent: true}); !desiredstate.IsConflict(err) {
		t.Fatalf("create over an existing entry: %v, want a conflict", err)
	}

	r2, err := h.Apply(ctx, &applyArgs{Name: "agent/a", Text: "two", ExpectRevision: r1.Revision})
	if err != nil {
		t.Fatalf("apply at the current revision: %v", err)
	}
	if r2.Revision <= r1.Revision {
		t.Fatalf("revision went %d -> %d", r1.Revision, r2.Revision)
	}

	// A writer that read r1 and writes after r2: conflict, the store keeps "two".
	_, err = h.Apply(ctx, &applyArgs{Name: "agent/a", Text: "stale", ExpectRevision: r1.Revision})
	var ce *desiredstate.ConflictError
	if !errors.As(err, &ce) || ce.Current != r2.Revision || ce.ExpectRevision != r1.Revision {
		t.Fatalf("stale apply: %v, want a ConflictError naming both revisions", err)
	}
	if got := mustGet(t, h, "agent/a"); got.Text != "two" || got.Revision != r2.Revision {
		t.Fatalf("a refused apply changed the store: %+v", got)
	}
	if _, err := h.Apply(ctx, &applyArgs{Name: "agent/none", Text: "x", ExpectRevision: r2.Revision}); !desiredstate.IsConflict(err) {
		t.Fatalf("expect_revision on an absent entry: %v, want a conflict", err)
	}
	if _, err := h.Apply(ctx, &applyArgs{Name: "agent/a", Text: "x", ExpectRevision: r2.Revision, ExpectAbsent: true}); err == nil || desiredstate.IsConflict(err) {
		t.Fatalf("both preconditions: %v, want an argument error", err)
	}

	r3, err := h.Apply(ctx, &applyArgs{Name: "agent/a", Text: "unconditional"})
	if err != nil || r3.Revision <= r2.Revision {
		t.Fatalf("unconditional apply: %v (revision %d after %d)", err, r3.Revision, r2.Revision)
	}
	list, err := h.List(ctx, &pbaccess.ResourceAgentMemoryActionListArgsDTO{})
	if err != nil || len(list.Items) != 1 || list.Items[0].Revision != r3.Revision || list.Items[0].Text != "unconditional" {
		t.Fatalf("list: %+v, %v", list, err)
	}
}

func TestDeletePrecondition(t *testing.T) {
	ctx := context.Background()
	h := New()
	r1, _ := h.Apply(ctx, &applyArgs{Name: "agent/a", Text: "one"})
	r2, _ := h.Apply(ctx, &applyArgs{Name: "agent/a", Text: "two"})

	del := func(rev uint64) error {
		_, err := h.Delete(ctx, &pbaccess.ResourceAgentMemoryActionDeleteArgsDTO{Name: "agent/a", ExpectRevision: rev})
		return err
	}
	if err := del(r1.Revision); !desiredstate.IsConflict(err) {
		t.Fatalf("delete at a stale revision: %v, want a conflict", err)
	}
	if got := mustGet(t, h, "agent/a"); got.Text != "two" {
		t.Fatalf("a refused delete changed the store: %+v", got)
	}
	if err := del(r2.Revision); err != nil {
		t.Fatalf("delete at the current revision: %v", err)
	}
	if err := del(r2.Revision); !desiredstate.IsConflict(err) {
		t.Fatalf("conditional delete of an absent entry: %v, want a conflict", err)
	}
	if err := del(0); err != nil {
		t.Fatalf("unconditional delete of an absent entry stays a no-op: %v", err)
	}
}

// Revisions survive Snapshot -> Restore, and a restored store issues revisions past
// every restored one — a client's revision from before the restart never names a
// different later write. An entry from a snapshot taken before revisions existed gets
// a non-zero one (0 would read as "no precondition").
func TestRestoreContinuesRevisions(t *testing.T) {
	ctx := context.Background()
	h := New()
	a, _ := h.Apply(ctx, &applyArgs{Name: "agent/a", Text: "a"})
	b, _ := h.Apply(ctx, &applyArgs{Name: "agent/b", Text: "b"})
	snap, err := h.Snapshot()
	if err != nil {
		t.Fatal(err)
	}

	// A snapshot whose revisions are far ahead of the wall clock (as after the clock
	// stepped back across a restart): the restored store still continues past them.
	var m map[string]*pbaccess.ResourceAgentMemoryActionGetResponseDTO
	if err := json.Unmarshal(snap, &m); err != nil {
		t.Fatal(err)
	}
	ahead := desiredstate.NextRevision(0) + 1<<40
	m["agent/b"].Revision = ahead
	snap, _ = json.Marshal(m)

	h2 := New()
	if err := h2.Restore(snap); err != nil {
		t.Fatal(err)
	}
	if got := mustGet(t, h2, "agent/a"); got.Revision != a.Revision {
		t.Fatalf("restored revision %d, was %d", got.Revision, a.Revision)
	}
	if _, err := h2.Apply(ctx, &applyArgs{Name: "agent/a", Text: "a2", ExpectRevision: a.Revision}); err != nil {
		t.Fatalf("a revision read before the restart no longer matches: %v", err)
	}
	if _, err := h2.Apply(ctx, &applyArgs{Name: "agent/b", Text: "b2", ExpectRevision: b.Revision}); !desiredstate.IsConflict(err) {
		t.Fatalf("precondition against the altered revision: %v, want a conflict", err)
	}
	c, err := h2.Apply(ctx, &applyArgs{Name: "agent/c", Text: "c"})
	if err != nil || c.Revision <= ahead {
		t.Fatalf("new revision %d after restoring %d: must be larger (%v)", c.Revision, ahead, err)
	}

	// A snapshot from before revisions: no revision field at all.
	h3 := New()
	if err := h3.Restore(json.RawMessage(`{"agent/old":{"name":"agent/old","text":"t"}}`)); err != nil {
		t.Fatal(err)
	}
	old := mustGet(t, h3, "agent/old")
	if old.Revision == 0 {
		t.Fatal("an entry restored without a revision kept 0")
	}
	if _, err := h3.Apply(ctx, &applyArgs{Name: "agent/old", Text: "t2", ExpectRevision: old.Revision}); err != nil {
		t.Fatal(err)
	}
}

// A revision Restore gives an entry from before revisions is saved although nothing else
// changes, so it is the same after the next restart.
func TestRestampedRevisionOutlivesRestarts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "desired.dat")
	keys := desiredstate.Keys{Current: desiredstate.Key{Secret: make([]byte, 32), Source: "test"}}
	run := func(s desiredstate.Store) {
		t.Helper()
		m := desiredstate.NewManager(path, keys, slog.New(slog.DiscardHandler))
		m.Register("agent_memory", s)
		if err := m.Load(); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		m.Run(ctx, time.Hour) // the final save only
	}
	run(legacySnapshot(`{"agent/old":{"name":"agent/old","text":"t"}}`))
	first, second := New(), New()
	run(first)
	if !first.Restamped() {
		t.Fatal("the entry had a revision already")
	}
	run(second)
	if a, b := mustGet(t, first, "agent/old").Revision, mustGet(t, second, "agent/old").Revision; a != b {
		t.Fatalf("revision %d became %d over a restart without a change", a, b)
	}
	if second.Restamped() {
		t.Fatal("restamped again")
	}
}

type legacySnapshot string

func (s legacySnapshot) Snapshot() (json.RawMessage, error) { return json.RawMessage(s), nil }
func (legacySnapshot) Restore(json.RawMessage) error        { return nil }

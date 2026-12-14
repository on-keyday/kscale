package secret

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"testing"

	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

func apply(t *testing.T, h *Handlers, name string) {
	t.Helper()
	if _, err := h.Apply(context.Background(), &pbaccess.ResourceSecretActionApplyArgsDTO{Name: name}); err != nil {
		t.Fatalf("apply %s: %v", name, err)
	}
}

// byID indexes Desired() and checks its invariants: config IDs unique and in range,
// exactly one active config when there is any secret.
func byID(t *testing.T, s *Store) (map[uint8]Config, Config) {
	t.Helper()
	out := map[uint8]Config{}
	var active []Config
	for _, c := range s.Desired() {
		if c.ConfigID > MaxConfigID {
			t.Fatalf("config ID %d out of range", c.ConfigID)
		}
		if _, dup := out[c.ConfigID]; dup {
			t.Fatalf("config ID %d held by two secrets", c.ConfigID)
		}
		out[c.ConfigID] = c
		if !c.AcceptOnly {
			active = append(active, c)
		}
	}
	if len(out) > 0 && len(active) != 1 {
		t.Fatalf("%d active configs, want exactly 1", len(active))
	}
	if len(active) == 1 {
		return out, active[0]
	}
	return out, Config{}
}

// TestReapplyChangesKeyAndConfigID: a re-apply mints a new key under a new codepoint,
// so CIDs issued with the old key are never read with the new one.
func TestReapplyChangesKeyAndConfigID(t *testing.T) {
	h := &Handlers{Store: NewStore()}
	apply(t, h, "k")
	_, first := byID(t, h.Store)
	apply(t, h, "k")
	all, second := byID(t, h.Store)
	if len(all) != 1 {
		t.Fatalf("%d configs after re-apply of one secret, want 1", len(all))
	}
	if second.ConfigID == first.ConfigID {
		t.Fatalf("re-apply kept config ID %d", first.ConfigID)
	}
	if bytes.Equal(second.Key, first.Key) {
		t.Fatal("re-apply kept the key")
	}
	// Seven re-applies in a row never reuse the codepoint the value before held.
	prev := second.ConfigID
	for i := 0; i < 7; i++ {
		apply(t, h, "k")
		_, cur := byID(t, h.Store)
		if cur.ConfigID == prev {
			t.Fatalf("re-apply %d reused config ID %d", i, prev)
		}
		prev = cur.ConfigID
	}
}

// TestConfigIDsUniqueAcrossNames: seven names get seven distinct IDs, the eighth is
// refused, and so is a re-apply that has no ID left besides its own current one.
func TestConfigIDsUniqueAcrossNames(t *testing.T) {
	h := &Handlers{Store: NewStore()}
	for i := 0; i <= MaxConfigID; i++ {
		apply(t, h, fmt.Sprintf("s%d", i))
		_, active := byID(t, h.Store)
		if got := h.Store.byName[fmt.Sprintf("s%d", i)].configID; active.ConfigID != got {
			t.Fatalf("active config %d is not the last applied secret's (%d)", active.ConfigID, got)
		}
	}
	if all, _ := byID(t, h.Store); len(all) != MaxConfigID+1 {
		t.Fatalf("%d distinct config IDs, want %d", len(all), MaxConfigID+1)
	}
	if _, err := h.Apply(context.Background(), &pbaccess.ResourceSecretActionApplyArgsDTO{Name: "s7"}); err == nil {
		t.Fatal("an eighth secret was given a config ID")
	}
	if _, err := h.Apply(context.Background(), &pbaccess.ResourceSecretActionApplyArgsDTO{Name: "s0"}); err == nil {
		t.Fatal("a re-apply with every other ID held was given one")
	}
	if len(h.Store.Desired()) != MaxConfigID+1 {
		t.Fatal("a refused apply changed the set")
	}
	// Deleting one frees its ID.
	if _, err := h.Delete(context.Background(), &pbaccess.ResourceSecretActionDeleteArgsDTO{Name: "s3"}); err != nil {
		t.Fatal(err)
	}
	byID(t, h.Store)
	apply(t, h, "s7")
	byID(t, h.Store)
}

// TestDeleteActiveFallsBack: deleting the active secret makes the one applied before
// it active.
func TestDeleteActiveFallsBack(t *testing.T) {
	h := &Handlers{Store: NewStore()}
	apply(t, h, "a")
	apply(t, h, "b")
	if _, err := h.Delete(context.Background(), &pbaccess.ResourceSecretActionDeleteArgsDTO{Name: "b"}); err != nil {
		t.Fatal(err)
	}
	_, active := byID(t, h.Store)
	if active.ConfigID != h.Store.byName["a"].configID {
		t.Fatalf("active config %d after deleting b, want a's", active.ConfigID)
	}
}

func TestSnapshotRestoreKeepsConfigIDs(t *testing.T) {
	h := &Handlers{Store: NewStore()}
	for _, n := range []string{"c", "a", "b", "a"} {
		apply(t, h, n)
	}
	want, wantActive := byID(t, h.Store)
	snap, err := h.Store.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	r := NewStore()
	if err := r.Restore(snap); err != nil {
		t.Fatal(err)
	}
	got, gotActive := byID(t, r)
	if len(got) != len(want) {
		t.Fatalf("%d configs after restore, want %d", len(got), len(want))
	}
	for id, c := range want {
		g, ok := got[id]
		if !ok || !bytes.Equal(g.Key, c.Key) || g.AcceptOnly != c.AcceptOnly {
			t.Fatalf("config %d changed across restore", id)
		}
	}
	if gotActive.ConfigID != wantActive.ConfigID {
		t.Fatalf("active config %d after restore, want %d", gotActive.ConfigID, wantActive.ConfigID)
	}
	// The next apply continues the sequence: it becomes active and takes a fresh ID.
	h2 := &Handlers{Store: r}
	apply(t, h2, "c")
	_, next := byID(t, r)
	if next.ConfigID != r.byName["c"].configID {
		t.Fatal("the apply after restore is not the active config")
	}
}

// TestRestoreLegacyAssignsConfigIDs: a snapshot from before config IDs gets distinct
// IDs in name order, and the largest value (the one the old reconcile left on every
// node) stays active.
func TestRestoreLegacyAssignsConfigIDs(t *testing.T) {
	legacy := map[string]map[string]any{
		"b": {"value": bytes.Repeat([]byte{9}, 16), "length": 16},
		"a": {"value": bytes.Repeat([]byte{1}, 16), "length": 16},
		"c": {"value": bytes.Repeat([]byte{5}, 16), "length": 16},
	}
	raw, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	s := NewStore()
	if err := s.Restore(raw); err != nil {
		t.Fatal(err)
	}
	for id, n := range []string{"a", "b", "c"} {
		if got := s.byName[n].configID; got != uint8(id) {
			t.Fatalf("legacy %s got config ID %d, want %d", n, got, id)
		}
	}
	_, active := byID(t, s)
	if active.ConfigID != 1 {
		t.Fatalf("active config %d, want 1 (b, the largest value)", active.ConfigID)
	}
	// A restore is stable: the same snapshot gives the same IDs again.
	snap, _ := s.Snapshot()
	r := NewStore()
	if err := r.Restore(snap); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"a", "b", "c"} {
		if r.byName[n].configID != s.byName[n].configID {
			t.Fatalf("%s changed config ID across a second restore", n)
		}
	}
}

func TestRestoreRejectsBadConfigIDs(t *testing.T) {
	for name, raw := range map[string]string{
		"reserved":  `{"a":{"value":"AAAAAAAAAAAAAAAAAAAAAA==","length":16,"config_id":7,"seq":1}}`,
		"duplicate": `{"a":{"value":"AAAAAAAAAAAAAAAAAAAAAA==","length":16,"config_id":2,"seq":1},"b":{"value":"AQEBAQEBAQEBAQEBAQEBAQ==","length":16,"config_id":2,"seq":2}}`,
	} {
		if err := NewStore().Restore(json.RawMessage(raw)); err == nil {
			t.Errorf("%s: Restore accepted it", name)
		}
	}
}

// TestFreedIDNotReusedAtOnce: deleting the active secret does not make its ID the
// next one handed out; CIDs issued under it may still be in flight.
func TestFreedIDNotReusedAtOnce(t *testing.T) {
	h := &Handlers{Store: NewStore()}
	apply(t, h, "a")
	apply(t, h, "b")
	freed := h.Store.byName["b"].configID
	if _, err := h.Delete(context.Background(), &pbaccess.ResourceSecretActionDeleteArgsDTO{Name: "b"}); err != nil {
		t.Fatal(err)
	}
	apply(t, h, "c")
	if got := h.Store.byName["c"].configID; got == freed {
		t.Fatalf("c got the just-freed config ID %d", got)
	}
}

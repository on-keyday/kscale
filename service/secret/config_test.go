package secret

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"sync"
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

// TestReapplyKeepsEverything: applying the names again, in another order than they were
// made in (a dump has them in name order), changes no key, no config ID and not which
// one is active. It still notifies, so that a re-apply retries a failed push.
func TestReapplyKeepsEverything(t *testing.T) {
	h := &Handlers{Store: NewStore()}
	apply(t, h, "b")
	apply(t, h, "c")
	apply(t, h, "a")
	apply(t, h, "0")
	if _, err := h.Delete(context.Background(), &pbaccess.ResourceSecretActionDeleteArgsDTO{Name: "0"}); err != nil {
		t.Fatal(err)
	}
	want, gen := h.Store.Desired(), h.Store.Generation()
	notified := 0
	h.Store.OnChange(func() { notified++ })
	var confirmed []uint64
	h.ConfirmPush = func(g uint64) error { confirmed = append(confirmed, g); return nil }
	for _, n := range []string{"a", "b", "c"} {
		resp, err := h.Apply(context.Background(), &pbaccess.ResourceSecretActionApplyArgsDTO{Name: n, Length: 16})
		if err != nil {
			t.Fatal(err)
		}
		if resp.Name != n || resp.Length != 16 {
			t.Fatalf("re-apply of %s answered %+v", n, resp)
		}
	}
	if got := h.Store.Desired(); !reflect.DeepEqual(got, want) {
		t.Fatal("a re-apply changed the configs")
	}
	if got := h.Store.Generation(); got != gen {
		t.Fatalf("a re-apply moved the generation %d to %d", gen, got)
	}
	if notified != 3 || !slices.Equal(confirmed, []uint64{gen, gen, gen}) {
		t.Fatalf("%d notifications, confirmed generations %v; want 3, each at %d", notified, confirmed, gen)
	}
	// A length no node takes is refused for an existing name too.
	if _, err := h.Apply(context.Background(), &pbaccess.ResourceSecretActionApplyArgsDTO{Name: "a", Length: 32}); err == nil {
		t.Fatal("length 32 was accepted for an existing secret")
	}
}

// TestConcurrentFirstApplies: of applies of one new name at the same time, one makes
// the value and the others keep it.
func TestConcurrentFirstApplies(t *testing.T) {
	h := &Handlers{Store: NewStore()}
	gens := make(chan uint64, 8)
	h.ConfirmPush = func(g uint64) error { gens <- g; return nil }
	var wg sync.WaitGroup
	for range cap(gens) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := h.Apply(context.Background(), &pbaccess.ResourceSecretActionApplyArgsDTO{Name: "k"}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	close(gens)
	for g := range gens {
		if g != h.Store.Generation() {
			t.Fatalf("an apply made generation %d, the store ends at %d: the value was made more than once", g, h.Store.Generation())
		}
	}
}

// TestRotateByNewName: a new name gets a new key under a new codepoint and becomes
// active; the old one stays, accept-only, until it is deleted.
func TestRotateByNewName(t *testing.T) {
	h := &Handlers{Store: NewStore()}
	apply(t, h, "k0")
	_, prev := byID(t, h.Store)
	for i := 1; i <= 2*(MaxConfigID+1); i++ {
		apply(t, h, fmt.Sprintf("k%d", i))
		all, cur := byID(t, h.Store)
		if cur.ConfigID == prev.ConfigID || bytes.Equal(cur.Key, prev.Key) {
			t.Fatalf("rotation %d kept the config ID or the key", i)
		}
		old, ok := all[prev.ConfigID]
		if !ok || !old.AcceptOnly || !bytes.Equal(old.Key, prev.Key) {
			t.Fatalf("rotation %d did not keep the old key as accept-only", i)
		}
		if _, err := h.Delete(context.Background(), &pbaccess.ResourceSecretActionDeleteArgsDTO{Name: fmt.Sprintf("k%d", i-1)}); err != nil {
			t.Fatal(err)
		}
		all, after := byID(t, h.Store)
		if len(all) != 1 || after.ConfigID != cur.ConfigID || !bytes.Equal(after.Key, cur.Key) {
			t.Fatalf("rotation %d: deleting the old secret changed the active one", i)
		}
		prev = cur
	}
}

// TestApplyReplacesUnusableValue: a value no node can use (one restored from the old
// string form, no longer 16 bytes) is not kept: applying the name makes a new one, also
// when every config ID is held. It keeps the ID, as no CID was issued with the old value.
func TestApplyReplacesUnusableValue(t *testing.T) {
	s := NewStore()
	if err := s.Restore(json.RawMessage(`{"k":{"value":"legacy-value","length":16}}`)); err != nil {
		t.Fatal(err)
	}
	h := &Handlers{Store: s}
	for i := range MaxConfigID {
		apply(t, h, fmt.Sprintf("s%d", i))
	}
	id := s.byName["k"].configID
	apply(t, h, "k")
	all, active := byID(t, s)
	if len(all) != MaxConfigID+1 || len(active.Key) != quicLBSecretLen || active.ConfigID != id {
		t.Fatalf("after the apply: %d configs, active %d with a %d-byte key; want k's, %d", len(all), active.ConfigID, len(active.Key), id)
	}
}

// TestConfigIDsUniqueAcrossNames: seven names get seven distinct IDs, the eighth is
// refused, and a re-apply of one of the seven needs no ID.
func TestConfigIDsUniqueAcrossNames(t *testing.T) {
	h := &Handlers{Store: NewStore()}
	for i := 0; i <= MaxConfigID; i++ {
		apply(t, h, fmt.Sprintf("s%d", i))
		_, active := byID(t, h.Store)
		if got := h.Store.byName[fmt.Sprintf("s%d", i)].configID; active.ConfigID != got {
			t.Fatalf("active config %d is not the last created secret's (%d)", active.ConfigID, got)
		}
	}
	if all, _ := byID(t, h.Store); len(all) != MaxConfigID+1 {
		t.Fatalf("%d distinct config IDs, want %d", len(all), MaxConfigID+1)
	}
	if _, err := h.Apply(context.Background(), &pbaccess.ResourceSecretActionApplyArgsDTO{Name: "s7"}); err == nil {
		t.Fatal("an eighth secret was given a config ID")
	}
	if _, err := h.Apply(context.Background(), &pbaccess.ResourceSecretActionApplyArgsDTO{Name: "s0"}); err != nil {
		t.Fatalf("re-apply with every ID held: %v", err)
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

// TestDeleteActiveFallsBack: deleting the active secret makes the one created before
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
	for _, n := range []string{"c", "b", "a"} {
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
	// The next new secret continues the sequence: it becomes active and takes a fresh ID.
	h2 := &Handlers{Store: r}
	apply(t, h2, "d")
	_, next := byID(t, r)
	if next.ConfigID != r.byName["d"].configID {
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

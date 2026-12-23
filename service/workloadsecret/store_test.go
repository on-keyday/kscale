package workloadsecret

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/desiredstate"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

const value = "hunter2-value"

func apply(t *testing.T, s *Store, name, v string) *pbaccess.ResourceWorkloadSecretActionApplyResponseDTO {
	t.Helper()
	resp, err := s.Apply(context.Background(), &pbaccess.ResourceWorkloadSecretActionApplyArgsDTO{Name: name, Value: v})
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// No northbound answer carries the value: apply, get and list, in their JSON
// form (what the CLI prints).
func TestValueIsWriteOnly(t *testing.T) {
	s := New()
	ctx := context.Background()
	applied := apply(t, s, "api", value)
	got, err := s.Get(ctx, &pbaccess.ResourceWorkloadSecretActionGetArgsDTO{Name: "api"})
	if err != nil {
		t.Fatal(err)
	}
	list, err := s.List(ctx, &pbaccess.ResourceWorkloadSecretActionListArgsDTO{})
	if err != nil {
		t.Fatal(err)
	}
	for what, v := range map[string]any{"apply": applied, "get": got, "list": list} {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), value) {
			t.Errorf("%s returns the value: %s", what, b)
		}
	}
	if got.Name != "api" || got.Version != 1 || got.UpdatedAt == "" || len(list.Items) != 1 {
		t.Fatalf("get = %+v, list = %+v", got, list.Items)
	}
}

func TestVersionCountsValueChanges(t *testing.T) {
	s := New()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	s.now = func() time.Time { return now }
	if r := apply(t, s, "api", "a"); r.Version != 1 || r.UpdatedAt != "2026-01-02T03:04:05Z" {
		t.Fatalf("first apply: %+v", r)
	}
	_, tag1, _ := s.Lookup("api")
	now = now.Add(time.Hour)
	if r := apply(t, s, "api", "a"); r.Version != 1 || r.UpdatedAt != "2026-01-02T03:04:05Z" {
		t.Fatalf("same value: %+v", r)
	}
	if _, tag, _ := s.Lookup("api"); tag != tag1 {
		t.Fatal("same value, different tag: the containers would be recreated")
	}
	if r := apply(t, s, "api", "b"); r.Version != 2 || r.UpdatedAt != "2026-01-02T04:04:05Z" {
		t.Fatalf("new value: %+v", r)
	}
	if v, tag, ok := s.Lookup("api"); !ok || v != "b" || tag == tag1 {
		t.Fatalf("after rotation: %q %q %v", v, tag, ok)
	}
}

// The tag is keyed (two stores, two keys: different tags for one value), covers
// the name, and is not the value's plain SHA-256.
func TestTagIsKeyed(t *testing.T) {
	a, b := New(), New()
	apply(t, a, "api", value)
	apply(t, a, "db", value)
	apply(t, b, "api", value)
	_, ta, _ := a.Lookup("api")
	_, tdb, _ := a.Lookup("db")
	_, tb, _ := b.Lookup("api")
	if ta == tb {
		t.Fatal("tag does not depend on the store's key")
	}
	if ta == tdb {
		t.Fatal("two secrets with one value share a tag")
	}
	sum := sha256.Sum256([]byte(value))
	if strings.HasPrefix(hex.EncodeToString(sum[:]), ta) {
		t.Fatal("tag is the plain SHA-256 of the value")
	}
	if _, _, ok := a.Lookup("absent"); ok {
		t.Fatal("absent secret found")
	}
}

// The value, version and the tag key survive a snapshot/restore (a CP restart):
// the tags stay the same, so no container is recreated by the restart.
func TestSnapshotRestore(t *testing.T) {
	s := New()
	apply(t, s, "api", "a")
	apply(t, s, "api", value)
	before, _ := s.Get(context.Background(), &pbaccess.ResourceWorkloadSecretActionGetArgsDTO{Name: "api"})
	_, tag, _ := s.Lookup("api")
	raw, err := s.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	r := New()
	if err := r.Restore(raw); err != nil {
		t.Fatal(err)
	}
	v, tag2, ok := r.Lookup("api")
	if !ok || v != value || tag2 != tag {
		t.Fatalf("restored %q tag %q (want %q) ok=%v", v, tag2, tag, ok)
	}
	after, _ := r.Get(context.Background(), &pbaccess.ResourceWorkloadSecretActionGetArgsDTO{Name: "api"})
	if after.Version != 2 || after.UpdatedAt != before.UpdatedAt {
		t.Fatalf("restored %+v, want %+v", after, before)
	}
	if err := New().Restore(json.RawMessage(`{"tag_key":"AAAA","secrets":{}}`)); err == nil {
		t.Fatal("a short tag key was accepted")
	}
}

func TestApplyValidatesAndDeleteNotifies(t *testing.T) {
	s := New()
	ctx := context.Background()
	if _, err := s.Apply(ctx, &pbaccess.ResourceWorkloadSecretActionApplyArgsDTO{Name: "api"}); err == nil {
		t.Fatal("empty value accepted")
	}
	if _, err := s.Apply(ctx, &pbaccess.ResourceWorkloadSecretActionApplyArgsDTO{Name: "../x", Value: "v"}); err == nil {
		t.Fatal("bad name accepted")
	}
	n := 0
	s.OnChange(func() { n++ })
	apply(t, s, "api", "v")
	if _, err := s.Delete(ctx, &pbaccess.ResourceWorkloadSecretActionDeleteArgsDTO{Name: "api"}); err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("notified %d times, want 2", n)
	}
	if _, _, ok := s.Lookup("api"); ok {
		t.Fatal("deleted secret still resolves")
	}
}

// Through the desired-state manager: the value comes back after a "restart"
// (a fresh manager and store on the same file), and the file does not hold it in
// plaintext.
func TestDesiredStateFileRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "desired.dat")
	key := bytes.Repeat([]byte{7}, 32)
	logger := slog.New(slog.DiscardHandler)

	s := New()
	apply(t, s, "api", value)
	_, tag, _ := s.Lookup("api")
	m := desiredstate.NewManager(path, desiredstate.Keys{Current: desiredstate.Key{Secret: key}}, logger)
	m.Register("workload_secret", s)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	m.Run(ctx, time.Hour) // cancelled: one final save, then return

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(value)) {
		t.Fatal("desired-state file holds the value in plaintext")
	}

	r := New()
	m2 := desiredstate.NewManager(path, desiredstate.Keys{Current: desiredstate.Key{Secret: key}}, logger)
	m2.Register("workload_secret", r)
	if err := m2.Load(); err != nil {
		t.Fatal(err)
	}
	if v, tag2, ok := r.Lookup("api"); !ok || v != value || tag2 != tag {
		t.Fatalf("after restart: %q tag %q (want %q) ok=%v", v, tag2, tag, ok)
	}
}

// An apply without a value keeps the stored one (a re-applied `--dump` holds
// names only); without a stored one it is refused.
func TestEmptyValueKeepsStored(t *testing.T) {
	s := New()
	apply(t, s, "api", value)
	_, tag, _ := s.Lookup("api")
	if r := apply(t, s, "api", ""); r.Version != 1 {
		t.Fatalf("empty apply changed the version: %+v", r)
	}
	if v, tag2, _ := s.Lookup("api"); v != value || tag2 != tag {
		t.Fatalf("empty apply changed the value: %q", v)
	}
	if _, err := s.Apply(context.Background(), &pbaccess.ResourceWorkloadSecretActionApplyArgsDTO{Name: "new"}); err == nil {
		t.Fatal("a new secret without a value was accepted")
	}
}

// Delete is refused while a declared container references the secret.
func TestDeleteRefusedWhileReferenced(t *testing.T) {
	s := New()
	apply(t, s, "api", value)
	users := []string{"app"}
	s.InUse = func(name string) []string {
		if name == "api" {
			return users
		}
		return nil
	}
	ctx := context.Background()
	if _, err := s.Delete(ctx, &pbaccess.ResourceWorkloadSecretActionDeleteArgsDTO{Name: "api"}); err == nil || !strings.Contains(err.Error(), "app") {
		t.Fatalf("delete of a referenced secret: err = %v", err)
	}
	if _, _, ok := s.Lookup("api"); !ok {
		t.Fatal("referenced secret deleted")
	}
	users = nil
	if _, err := s.Delete(ctx, &pbaccess.ResourceWorkloadSecretActionDeleteArgsDTO{Name: "api"}); err != nil {
		t.Fatalf("delete after the reference went: %v", err)
	}
}

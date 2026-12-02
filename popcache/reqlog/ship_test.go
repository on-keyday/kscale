package reqlog

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeInserter stores records by id; it can be down (every call fails) or reject
// one poisoned id while up (a data error, like Postgres refusing a value).
type fakeInserter struct {
	got    map[string]Record
	order  []string
	stores map[string]int
	down   bool
	poison string
}

func newFakeInserter() *fakeInserter {
	return &fakeInserter{got: map[string]Record{}, stores: map[string]int{}}
}

func (f *fakeInserter) Insert(ctx context.Context, rs []Record) error {
	if f.down {
		return errors.New("connection refused")
	}
	for _, r := range rs {
		if r.ID == f.poison {
			return fmt.Errorf("bad value in %s", r.ID)
		}
	}
	for _, r := range rs {
		if _, ok := f.got[r.ID]; !ok {
			f.order = append(f.order, r.ID)
		}
		f.got[r.ID] = r
		f.stores[r.ID]++
	}
	return nil
}

func (f *fakeInserter) Ping(ctx context.Context) error {
	if f.down {
		return errors.New("connection refused")
	}
	return nil
}

func writeRecs(t *testing.T, s *FileSink, ids ...string) {
	t.Helper()
	for _, id := range ids {
		s.Write(Record{ID: id, Path: "/" + id})
	}
}

// Records reach the inserter once each, in order, across shipper restarts (the
// offset is saved), across a rotation, and after the database comes back.
func TestShipperShipsEveryRecordOnce(t *testing.T) {
	dir := t.TempDir()
	sink, err := NewFileSink(dir, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	ins := newFakeInserter()
	newShipper := func() *Shipper { return &Shipper{Dir: dir, Ins: ins, Batch: 2} }
	ctx := context.Background()

	writeRecs(t, sink, "a", "b", "c")
	if _, err := newShipper().ShipOnce(ctx); err != nil {
		t.Fatal(err)
	}
	ins.down = true
	writeRecs(t, sink, "d")
	if _, err := newShipper().ShipOnce(ctx); err == nil {
		t.Fatal("ship to a down database reported success")
	}
	ins.down = false
	writeRecs(t, sink, "e")
	// Rotate by hand: what the sink does when a file fills up.
	sink.Close()
	os.Rename(filepath.Join(dir, "requests.jsonl"), filepath.Join(dir, "requests.jsonl.1"))
	sink, _ = NewFileSink(dir, 1<<20)
	writeRecs(t, sink, "f", "g")
	sh := newShipper()
	for i := 0; i < 5; i++ {
		if _, err := sh.ShipOnce(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if got := strings.Join(ins.order, ""); got != "abcdefg" {
		t.Fatalf("shipped %q, want abcdefg once each in order", got)
	}
	for id, n := range ins.stores {
		if n != 1 {
			t.Errorf("%s stored %d times, want once (the saved position must hold)", id, n)
		}
	}
}

// A line still being written is left for the next round.
func TestShipperWaitsForWholeLine(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "requests.jsonl"), []byte(`{"id":"a"}`+"\n"+`{"id":"b"`), 0o640)
	ins := newFakeInserter()
	sh := &Shipper{Dir: dir, Ins: ins, Batch: 10}
	if _, err := sh.ShipOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(ins.order) != 1 || ins.order[0] != "a" {
		t.Fatalf("shipped %v, want only the complete line", ins.order)
	}
	f, _ := os.OpenFile(filepath.Join(dir, "requests.jsonl"), os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(`}` + "\n")
	f.Close()
	sh.ShipOnce(context.Background())
	if len(ins.order) != 2 || ins.order[1] != "b" {
		t.Fatalf("shipped %v after the line completed", ins.order)
	}
}

// One record the database refuses (while it is up) is skipped, not retried
// forever: the records around it still go through.
func TestShipperSkipsPoisonedRecord(t *testing.T) {
	dir := t.TempDir()
	sink, _ := NewFileSink(dir, 1<<20)
	writeRecs(t, sink, "a", "bad", "c")
	ins := newFakeInserter()
	ins.poison = "bad"
	sh := &Shipper{Dir: dir, Ins: ins, Batch: 10}
	if _, err := sh.ShipOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(ins.order, ","); got != "a,c" {
		t.Fatalf("shipped %q, want a,c", got)
	}
}

// NUL cannot be stored in Postgres text or jsonb: it is replaced by U+2400 in
// every string field (the body, stored as bytes, keeps it).
func TestSanitizeNUL(t *testing.T) {
	r := Record{Path: "/a\x00b", Headers: map[string][]string{"X\x00": {"v\x00"}}, Body: []byte("x\x00y")}
	s := r.sanitized()
	if s.Path != "/a␀b" || s.Headers["X␀"][0] != "v␀" || string(s.Body) != "x\x00y" {
		t.Fatalf("%+v", s)
	}
}

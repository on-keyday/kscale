package dataplane

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLocalStatusWrittenOnChange(t *testing.T) {
	path := filepath.Join(t.TempDir(), "status.l4lb.json")
	w := &localStatusWriter{path: path, file: localStatusFile{Version: 1, DpType: "l4lb", PID: 42}}
	read := func() localStatusFile {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var f localStatusFile
		if err := json.Unmarshal(b, &f); err != nil {
			t.Fatal(err)
		}
		return f
	}
	t0 := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := w.update(LocalStatus{AppStatus: "Initialized"}, t0); err != nil {
		t.Fatal(err)
	}
	if f := read(); f.PID != 42 || f.AppStatus != "Initialized" || !f.ChangedAt.Equal(t0) {
		t.Fatalf("file = %+v", f)
	}
	if err := w.update(LocalStatus{AppStatus: "Initialized"}, t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if f := read(); !f.ChangedAt.Equal(t0) {
		t.Fatal("rewritten without a change")
	}
	if err := w.update(LocalStatus{AppStatus: "Error", Error: "size mismatch"}, t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if f := read(); f.AppStatus != "Error" || f.Error != "size mismatch" || !f.ChangedAt.Equal(t0.Add(time.Hour)) {
		t.Fatalf("file = %+v", f)
	}
}

// A write that fails is tried again, and reported once.
func TestLocalStatusRetriesFailedWrite(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "missing")
	w := &localStatusWriter{path: filepath.Join(dir, "status.l4lb.json")}
	st := LocalStatus{AppStatus: "Running"}
	if err := w.update(st, time.Now()); err == nil {
		t.Fatal("no error for a missing directory")
	}
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := w.update(st, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(w.path); err != nil {
		t.Fatal(err)
	}
}

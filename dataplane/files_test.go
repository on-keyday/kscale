package dataplane

import (
	"os"
	"path/filepath"
	"testing"
)

// TestWriteFileAtomic: the file is replaced whole, with the requested mode, and no
// temp file is left behind.
func TestWriteFileAtomic(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "lb.o")
	for _, content := range []string{"v1-longer-content", "v2"} {
		if err := writeFileAtomic(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(p)
		if err != nil || string(got) != content {
			t.Fatalf("content = %q (%v), want %q", got, err, content)
		}
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o644 {
		t.Fatalf("mode = %v", fi.Mode().Perm())
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("leftover files: %v", entries)
	}
}

// Agents of different apps may share DataDir; each must get its own object
// directory, or one agent's GC removes the files another one runs.
func TestObjectDirIsPerApp(t *testing.T) {
	a := ObjectDir(Config{DataDir: "/data", App: "workload"})
	b := ObjectDir(Config{DataDir: "/data", App: "l4lb"})
	if a == b || a != "/data/dp_objects-workload" {
		t.Fatalf("ObjectDir = %q, %q; want distinct per-app directories /data/dp_objects-<app>", a, b)
	}
}

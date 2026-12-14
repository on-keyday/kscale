package cplanefile

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

func blobNames(t *testing.T, s *Store) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(s.dir, blobsDir))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names
}

// temps lists the temp files left anywhere in the store.
func temps(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && strings.HasPrefix(d.Name(), tempPrefix) {
			out = append(out, p)
		}
		return nil
	})
	return out
}

func mustPut(t *testing.T, s *Store, name, content string) {
	t.Helper()
	if _, err := s.Put(name, []byte(content), "admin.test", PutCondition{}, nil); err != nil {
		t.Fatal(err)
	}
}

func expectContent(t *testing.T, s *Store, name, want string) {
	t.Helper()
	b, err := s.Read(name)
	if err != nil || string(b) != want {
		t.Fatalf("Read(%s) = %q, %v; want %q", name, b, err, want)
	}
}

// A write that fails at any step leaves the previous content readable (also after a
// restart), no temp file, and no blob nothing references; no callback fires.
func TestFailedWriteKeepsThePreviousContent(t *testing.T) {
	boom := errors.New("injected")
	cases := []struct {
		name   string
		inject func(s *Store)
	}{
		{"temp write of the blob fails", func(s *Store) {
			s.writeFile = func(*os.File, []byte) (int, error) { return 0, boom }
		}},
		{"rename of the blob fails", func(s *Store) {
			s.rename = func(string, string) error { return boom }
		}},
		{"rename of the index fails", func(s *Store) {
			s.rename = func(oldpath, newpath string) error {
				if filepath.Base(newpath) == indexFile {
					return boom
				}
				return os.Rename(oldpath, newpath)
			}
		}},
		{"temp write of the index fails", func(s *Store) {
			n := 0
			s.writeFile = func(f *os.File, b []byte) (int, error) {
				if n++; n == 2 { // the blob, then the index
					return 0, boom
				}
				return f.Write(b)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			s, err := NewStore(dir, Options{})
			if err != nil {
				t.Fatal(err)
			}
			mustPut(t, s, "lb.o", "old")
			fired := 0
			s.OnUpload(func(string) { fired++ })
			tc.inject(s)
			if _, err := s.Put("lb.o", []byte("new"), "", PutCondition{}, nil); !errors.Is(err, boom) {
				t.Fatalf("Put err = %v, want the injected failure", err)
			}
			expectContent(t, s, "lb.o", "old")
			if fired != 0 {
				t.Fatalf("OnUpload fired %d times for a failed write", fired)
			}
			if left := temps(t, dir); len(left) != 0 {
				t.Fatalf("temp files left: %v", left)
			}
			if blobs := blobNames(t, s); len(blobs) != 1 || DigestPrefix+blobs[0] != Digest([]byte("old")) {
				t.Fatalf("blobs = %v, want only the old content", blobs)
			}
			reopened, err := NewStore(dir, Options{})
			if err != nil {
				t.Fatal(err)
			}
			expectContent(t, reopened, "lb.o", "old")
		})
	}
}

// What a crash between the steps leaves (a temp file, a blob the index never
// committed) is cleaned up on open, and the committed content is what is read.
func TestOpenCleansWhatACrashLeft(t *testing.T) {
	dir := t.TempDir()
	s, err := NewStore(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	mustPut(t, s, "lb.o", "old")
	blobs := filepath.Join(dir, blobsDir)
	orphan := Digest([]byte("half"))
	if err := os.WriteFile(filepath.Join(blobs, strings.TrimPrefix(orphan, DigestPrefix)), []byte("half"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Join(blobs, tempPrefix+"1"), filepath.Join(dir, tempPrefix+"2")} {
		if err := os.WriteFile(p, []byte("partial"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	s, err = NewStore(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	expectContent(t, s, "lb.o", "old")
	if left := temps(t, dir); len(left) != 0 {
		t.Fatalf("temp files left: %v", left)
	}
	if got := blobNames(t, s); len(got) != 1 {
		t.Fatalf("blobs = %v, want the orphan removed", got)
	}
}

func TestReopenKeepsEntriesAndHistory(t *testing.T) {
	dir := t.TempDir()
	s, err := NewStore(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	mustPut(t, s, "lb.o", "v1")
	mustPut(t, s, "lb.o", "v2")
	s, err = NewStore(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	e, ok := s.Stat("lb.o")
	if !ok || e.Current.Digest != Digest([]byte("v2")) || e.Current.UploadedBy != "admin.test" ||
		len(e.History) != 1 || e.History[0].Digest != Digest([]byte("v1")) {
		t.Fatalf("entry after reopen = %+v", e)
	}
}

// A blob whose bytes no longer match its digest is an error, never pushed.
func TestReadRefusesADamagedBlob(t *testing.T) {
	dir := t.TempDir()
	s, err := NewStore(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	mustPut(t, s, "lb.o", "good")
	p := s.blobPath(Digest([]byte("good")))
	if err := os.WriteFile(p, []byte("evil"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Read("lb.o"); err == nil {
		t.Fatal("Read of a damaged blob succeeded")
	}
}

// Once index.json is renamed into place the write is done, even if syncing the
// directory afterwards fails: memory, disk and the blobs agree on the new content.
func TestDirSyncFailureAfterTheIndexRenameStillCommits(t *testing.T) {
	dir := t.TempDir()
	s, err := NewStore(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	mustPut(t, s, "lb.o", "old")
	s.syncDir = func(string) error { return errors.New("injected") }
	if _, err := s.Put("lb.o", []byte("new"), "", PutCondition{}, nil); err != nil {
		t.Fatalf("Put = %v, want committed", err)
	}
	expectContent(t, s, "lb.o", "new")
	reopened, err := NewStore(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	expectContent(t, reopened, "lb.o", "new")
}

// Blobs without an index mean the index was lost: opening would collect them all,
// so the store refuses to open instead.
func TestOpenRefusesBlobsWithoutAnIndex(t *testing.T) {
	dir := t.TempDir()
	s, err := NewStore(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	mustPut(t, s, "lb.o", "LB")
	if err := os.Remove(filepath.Join(dir, indexFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := NewStore(dir, Options{}); err == nil {
		t.Fatal("open without index.json succeeded")
	}
	if got := blobNames(t, s); len(got) != 1 {
		t.Fatalf("blobs = %v, want them kept", got)
	}
}

// An upload of the content a damaged blob should hold rewrites it.
func TestUploadOfTheSameContentRepairsADamagedBlob(t *testing.T) {
	s, err := NewStore(t.TempDir(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	mustPut(t, s, "lb.o", "good")
	if err := os.WriteFile(s.blobPath(Digest([]byte("good"))), []byte("evil"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustPut(t, s, "lb.o", "good")
	expectContent(t, s, "lb.o", "good")
}

// The flat directory of the store before this layout is imported on open: each file
// becomes the current content of its name (uploaded_at = its mtime), and the
// directory is then renamed aside with its files, for a manual rollback.
func TestOpenImportsTheLegacyFlatStore(t *testing.T) {
	data := t.TempDir()
	legacy := filepath.Join(data, "cplane_files")
	if err := os.MkdirAll(legacy, 0o755); err != nil {
		t.Fatal(err)
	}
	mtime := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	// A dot file was a valid name in the old store too.
	for name, content := range map[string]string{"lb.o": "LB", "init_crypto.o": "IC", ".hidden": "H"} {
		p := filepath.Join(legacy, name)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, mtime, mtime); err != nil {
			t.Fatal(err)
		}
	}
	dir := filepath.Join(data, "cplane_store")
	s, err := NewStore(dir, Options{LegacyDir: legacy})
	if err != nil {
		t.Fatal(err)
	}
	expectContent(t, s, "lb.o", "LB")
	expectContent(t, s, "init_crypto.o", "IC")
	expectContent(t, s, ".hidden", "H")
	e, _ := s.Stat("lb.o")
	if !e.Current.UploadedAt.Equal(mtime) || e.Current.UploadedBy != "" {
		t.Fatalf("imported descriptor = %+v", e.Current)
	}
	if _, err := os.Stat(legacy); !os.IsNotExist(err) {
		t.Fatalf("legacy dir after import: %v, want it renamed", err)
	}
	if b, err := os.ReadFile(filepath.Join(legacy+".imported", "lb.o")); err != nil || string(b) != "LB" {
		t.Fatalf("renamed legacy file = %q, %v", b, err)
	}
	// Opening again (no legacy dir any more) keeps what was imported.
	s, err = NewStore(dir, Options{LegacyDir: legacy})
	if err != nil {
		t.Fatal(err)
	}
	expectContent(t, s, "lb.o", "LB")
}

// A legacy directory that shows up again (after a downgrade and an upgrade, or an
// interrupted import) never overrides what the store holds: only names the index
// lacks are imported.
func TestImportNeverOverridesTheStore(t *testing.T) {
	data := t.TempDir()
	legacy := filepath.Join(data, "cplane_files")
	dir := filepath.Join(data, "cplane_store")
	s, err := NewStore(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	mustPut(t, s, "other.o", "O1")
	if err := os.MkdirAll(legacy, 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(legacy, "other.o"), []byte("O2"), 0o644)
	os.WriteFile(filepath.Join(legacy, "new.o"), []byte("N"), 0o644)
	os.MkdirAll(legacy+".imported", 0o755) // an earlier import's leftovers
	s, err = NewStore(dir, Options{LegacyDir: legacy})
	if err != nil {
		t.Fatal(err)
	}
	expectContent(t, s, "other.o", "O1")
	if e, _ := s.Stat("other.o"); len(e.History) != 0 || e.Current.UploadedBy != "admin.test" {
		t.Fatalf("other.o = %+v, want untouched", e)
	}
	expectContent(t, s, "new.o", "N")
	if _, err := os.Stat(filepath.Join(legacy+".imported.1", "other.o")); err != nil {
		t.Fatalf("second legacy dir not renamed aside: %v", err)
	}
}

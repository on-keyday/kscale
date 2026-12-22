package cplanefile

import (
	"bytes"
	"errors"
	"io/fs"
	"log/slog"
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
		if err == nil && (strings.HasPrefix(d.Name(), tempPrefix) || strings.HasPrefix(d.Name(), flatTempPrefix)) {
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

// A write that fails at any step before the index rename leaves the previous content
// readable (also after a restart), the flat copy as it was, no temp file, and no blob
// nothing references; no callback fires.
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
		{"rename of the flat file fails", func(s *Store) {
			s.rename = func(oldpath, newpath string) error {
				if filepath.Dir(newpath) == s.opts.FlatDir {
					return boom
				}
				return os.Rename(oldpath, newpath)
			}
		}},
		// The blob's directory entry must be durable before the index points at it.
		{"sync of the blob directory fails", func(s *Store) {
			s.syncDir = func(dir string) error {
				if dir == filepath.Join(s.dir, blobsDir) {
					return boom
				}
				return syncDir(dir)
			}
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
				if n++; n == 3 { // the blob, the flat file, then the index
					return 0, boom
				}
				return f.Write(b)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data := t.TempDir()
			dir := filepath.Join(data, "cplane_store")
			opts := Options{FlatDir: filepath.Join(data, "cplane_files")}
			s, err := NewStore(dir, opts)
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
			if b, err := os.ReadFile(filepath.Join(opts.FlatDir, "lb.o")); err != nil || string(b) != "old" {
				t.Fatalf("flat copy = %q, %v; want old", b, err)
			}
			if fired != 0 {
				t.Fatalf("OnUpload fired %d times for a failed write", fired)
			}
			if left := temps(t, data); len(left) != 0 {
				t.Fatalf("temp files left: %v", left)
			}
			if blobs := blobNames(t, s); len(blobs) != 1 || DigestPrefix+blobs[0] != Digest([]byte("old")) {
				t.Fatalf("blobs = %v, want only the old content", blobs)
			}
			reopened, err := NewStore(dir, opts)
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
	s.syncDir = func(d string) error {
		if d == dir { // the index's directory, after its rename
			return errors.New("injected")
		}
		return syncDir(d)
	}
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

func logTo(buf *bytes.Buffer) *slog.Logger {
	return slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

func readFlat(t *testing.T, flat, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(flat, name))
	if err != nil {
		t.Fatalf("flat %s: %v", name, err)
	}
	return string(b)
}

// The files of the previous store are imported on open (uploaded_at = mtime), and the
// flat directory stays: every write keeps it holding each name's current content.
func TestFlatDirectoryIsImportedAndKeptCurrent(t *testing.T) {
	data := t.TempDir()
	flat := filepath.Join(data, "cplane_files")
	if err := os.MkdirAll(flat, 0o755); err != nil {
		t.Fatal(err)
	}
	mtime := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	// A dot file was a valid name in the old store too.
	for name, content := range map[string]string{"lb.o": "LB", "init_crypto.o": "IC", ".hidden": "H"} {
		p := filepath.Join(flat, name)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, mtime, mtime); err != nil {
			t.Fatal(err)
		}
	}
	dir := filepath.Join(data, "cplane_store")
	s, err := NewStore(dir, Options{FlatDir: flat})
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
	mustPut(t, s, "lb.o", "LB2")
	mustPut(t, s, "new.o", "N")
	if err := s.Delete("init_crypto.o", nil); err != nil {
		t.Fatal(err)
	}
	if got := readFlat(t, flat, "lb.o"); got != "LB2" {
		t.Fatalf("flat lb.o = %q", got)
	}
	if got := readFlat(t, flat, "new.o"); got != "N" {
		t.Fatalf("flat new.o = %q", got)
	}
	if _, err := os.Stat(filepath.Join(flat, "init_crypto.o")); !os.IsNotExist(err) {
		t.Fatalf("flat init_crypto.o after delete: %v", err)
	}
	// Reopening finds nothing to take in: the history is what the writes made.
	s, err = NewStore(dir, Options{FlatDir: flat})
	if err != nil {
		t.Fatal(err)
	}
	if e, _ := s.Stat("lb.o"); e.Current.UploadedBy != "admin.test" || len(e.History) != 1 {
		t.Fatalf("lb.o after reopen = %+v", e)
	}
}

// A rollback to the previous binary and back: start this store, start the previous
// one on the same data, upload and delete there, start this store again. The previous
// binary sees the current files, and this store then serves what it left.
func TestRollbackToThePreviousBinaryAndBack(t *testing.T) {
	data := t.TempDir()
	flat := filepath.Join(data, "cplane_files")
	dir := filepath.Join(data, "cplane_store")

	// Before the upgrade: the previous binary's store.
	prev, err := newPrevStore(flat)
	if err != nil {
		t.Fatal(err)
	}
	prev.Upload("lb.o", []byte("v1"))
	prev.Upload("x.o", []byte("X"))

	// This binary: imports, then uploads.
	s, err := NewStore(dir, Options{FlatDir: flat})
	if err != nil {
		t.Fatal(err)
	}
	mustPut(t, s, "lb.o", "v2")
	mustPut(t, s, "y.o", "Y")

	// Rolled back: the previous binary serves the current files.
	prev, err = newPrevStore(flat)
	if err != nil {
		t.Fatal(err)
	}
	if names, _ := prev.List(); strings.Join(names, ",") != "lb.o,x.o,y.o" {
		t.Fatalf("previous binary lists %v", names)
	}
	if b, err := prev.Read("lb.o"); err != nil || string(b) != "v2" {
		t.Fatalf("previous binary reads lb.o = %q, %v; want v2", b, err)
	}
	// ...and changes the store its way.
	if err := prev.Upload("lb.o", []byte("v3")); err != nil {
		t.Fatal(err)
	}
	if err := prev.Delete("x.o"); err != nil {
		t.Fatal(err)
	}
	if err := prev.Upload("z.o", []byte("Z")); err != nil {
		t.Fatal(err)
	}

	// This binary again: what the previous one left is what it serves.
	var logs bytes.Buffer
	s, err = NewStore(dir, Options{FlatDir: flat, Logger: logTo(&logs)})
	if err != nil {
		t.Fatal(err)
	}
	expectContent(t, s, "lb.o", "v3")
	expectContent(t, s, "y.o", "Y")
	expectContent(t, s, "z.o", "Z")
	if _, err := s.Read("x.o"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("x.o after the previous binary deleted it: %v", err)
	}
	e, _ := s.Stat("lb.o")
	if len(e.History) != 2 || e.History[0].Digest != Digest([]byte("v2")) || e.History[1].Digest != Digest([]byte("v1")) {
		t.Fatalf("lb.o history = %+v, want [v2 v1]", e.History)
	}
	logged(t, &logs, "other content than the index", "file=lb.o")
	logged(t, &logs, "gone from the flat directory", "file=x.o")
}

// An unreadable file in the flat directory is logged, the open goes on, and the
// index keeps what it has for that name.
func TestUnreadableFlatFileIsLoggedAndLeftAlone(t *testing.T) {
	data := t.TempDir()
	flat := filepath.Join(data, "cplane_files")
	dir := filepath.Join(data, "cplane_store")
	s, err := NewStore(dir, Options{FlatDir: flat})
	if err != nil {
		t.Fatal(err)
	}
	mustPut(t, s, "lb.o", "LB")
	if err := os.Remove(filepath.Join(flat, "lb.o")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"lb.o", "ghost.o"} {
		if err := os.Symlink(filepath.Join(data, "missing"), filepath.Join(flat, name)); err != nil {
			t.Fatal(err)
		}
	}
	var logs bytes.Buffer
	s, err = NewStore(dir, Options{FlatDir: flat, Logger: logTo(&logs)})
	if err != nil {
		t.Fatal(err)
	}
	expectContent(t, s, "lb.o", "LB")
	if _, ok := s.Stat("ghost.o"); ok {
		t.Fatal("ghost.o imported from a dangling link")
	}
	if n := strings.Count(logs.String(), "unreadable"); n != 2 {
		t.Fatalf("unreadable logged %d times, want 2:\n%s", n, logs.String())
	}
}

// A store whose flat directory is gone (removed by hand) recreates it from the index
// rather than taking every name as deleted.
func TestMissingFlatDirectoryIsRecreatedFromTheIndex(t *testing.T) {
	data := t.TempDir()
	flat := filepath.Join(data, "cplane_files")
	dir := filepath.Join(data, "cplane_store")
	s, err := NewStore(dir, Options{FlatDir: flat})
	if err != nil {
		t.Fatal(err)
	}
	mustPut(t, s, "lb.o", "LB")
	if err := os.RemoveAll(flat); err != nil {
		t.Fatal(err)
	}
	s, err = NewStore(dir, Options{FlatDir: flat})
	if err != nil {
		t.Fatal(err)
	}
	expectContent(t, s, "lb.o", "LB")
	if got := readFlat(t, flat, "lb.o"); got != "LB" {
		t.Fatalf("flat lb.o = %q", got)
	}
}

// logged fails t unless one line of logs contains every part.
func logged(t *testing.T, logs *bytes.Buffer, parts ...string) {
	t.Helper()
	for _, line := range strings.Split(logs.String(), "\n") {
		ok := true
		for _, p := range parts {
			ok = ok && strings.Contains(line, p)
		}
		if ok {
			return
		}
	}
	t.Errorf("no log line with %q:\n%s", parts, logs.String())
}

func flatStore(t *testing.T, logs *bytes.Buffer) (s *Store, dir, flat string) {
	t.Helper()
	data := t.TempDir()
	dir, flat = filepath.Join(data, "cplane_store"), filepath.Join(data, "cplane_files")
	opts := Options{FlatDir: flat}
	if logs != nil {
		opts.Logger = logTo(logs)
	}
	s, err := NewStore(dir, opts)
	if err != nil {
		t.Fatal(err)
	}
	return s, dir, flat
}

// An empty flat directory without this store's mark (recreated empty by the previous
// binary, or by hand) is not read as "every file deleted": the files are written
// back from the index and the directory is marked again.
func TestUnmarkedEmptyFlatDirectoryDeletesNothing(t *testing.T) {
	s, dir, flat := flatStore(t, nil)
	mustPut(t, s, "lb.o", "LB")
	if err := os.RemoveAll(flat); err != nil {
		t.Fatal(err)
	}
	if _, err := newPrevStore(flat); err != nil { // its NewStore: MkdirAll
		t.Fatal(err)
	}
	s, err := NewStore(dir, Options{FlatDir: flat})
	if err != nil {
		t.Fatal(err)
	}
	expectContent(t, s, "lb.o", "LB")
	if got := readFlat(t, flat, "lb.o"); got != "LB" {
		t.Fatalf("flat lb.o = %q", got)
	}
	if _, err := os.Stat(s.flatMarkPath()); err != nil {
		t.Fatalf("mark after the rebuild: %v", err)
	}
	// The previous binary does not list the mark.
	prev, _ := newPrevStore(flat)
	if names, _ := prev.List(); strings.Join(names, ",") != "lb.o" {
		t.Fatalf("previous binary lists %v", names)
	}
}

// A delete whose index write fails puts the flat file back from the blob.
func TestFailedDeleteRestoresTheFlatFile(t *testing.T) {
	s, dir, flat := flatStore(t, nil)
	mustPut(t, s, "lb.o", "LB")
	s.rename = func(oldpath, newpath string) error {
		if filepath.Base(newpath) == indexFile {
			return errors.New("injected")
		}
		return os.Rename(oldpath, newpath)
	}
	if err := s.Delete("lb.o", nil); err == nil {
		t.Fatal("Delete succeeded")
	}
	expectContent(t, s, "lb.o", "LB")
	if got := readFlat(t, flat, "lb.o"); got != "LB" {
		t.Fatalf("flat lb.o = %q", got)
	}
	s, err := NewStore(dir, Options{FlatDir: flat})
	if err != nil {
		t.Fatal(err)
	}
	expectContent(t, s, "lb.o", "LB")
}

// A failed delete whose flat file cannot be put back unmarks the flat directory, so
// the next start writes the file back instead of completing the delete.
func TestFailedDeleteThatCannotBeUndoneDoesNotTakeEffect(t *testing.T) {
	var logs bytes.Buffer
	s, dir, flat := flatStore(t, &logs)
	mustPut(t, s, "lb.o", "LB")
	s.rename = func(oldpath, newpath string) error {
		if filepath.Base(newpath) == indexFile || filepath.Dir(newpath) == flat {
			return errors.New("injected")
		}
		return os.Rename(oldpath, newpath)
	}
	if err := s.Delete("lb.o", nil); err == nil {
		t.Fatal("Delete succeeded")
	}
	if _, err := os.Stat(filepath.Join(flat, "lb.o")); !os.IsNotExist(err) {
		t.Fatalf("flat lb.o: %v, want it gone (the restore failed)", err)
	}
	logged(t, &logs, "could not put the flat copy back", "lb.o")
	s, err := NewStore(dir, Options{FlatDir: flat})
	if err != nil {
		t.Fatal(err)
	}
	expectContent(t, s, "lb.o", "LB")
	if got := readFlat(t, flat, "lb.o"); got != "LB" {
		t.Fatalf("flat lb.o = %q", got)
	}
}

// A failed fsync of the flat directory fails the upload; the flat file is put back
// (only that put-back's durability is in doubt, a warning, not an error).
func TestFlatDirectorySyncFailureFailsTheUpload(t *testing.T) {
	var logs bytes.Buffer
	s, _, flat := flatStore(t, &logs)
	mustPut(t, s, "lb.o", "old")
	s.syncDir = func(d string) error {
		if d == flat {
			return errors.New("injected")
		}
		return syncDir(d)
	}
	if _, err := s.Put("lb.o", []byte("new"), "", PutCondition{}, nil); err == nil {
		t.Fatal("Put succeeded")
	}
	expectContent(t, s, "lb.o", "old")
	if got := readFlat(t, flat, "lb.o"); got != "old" {
		t.Fatalf("flat lb.o = %q", got)
	}
	if strings.Contains(logs.String(), "could not put the flat copy back") {
		t.Fatalf("restored copy logged as not restored:\n%s", logs.String())
	}
	if _, err := os.Stat(s.flatMarkPath()); err != nil {
		t.Fatalf("mark after a restored copy: %v", err)
	}
}

// A fresh store writes its index at once, so blobs never exist without one.
func TestFreshStoreHasAnIndex(t *testing.T) {
	dir := t.TempDir()
	if _, err := NewStore(dir, Options{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, indexFile)); err != nil {
		t.Fatalf("index after open: %v", err)
	}
}

// Files taken in from the flat directory are not bound by the limits; a store left
// over the total still takes replacements that do not grow it.
func TestOverLimitStoreTakesReplacements(t *testing.T) {
	data := t.TempDir()
	flat := filepath.Join(data, "cplane_files")
	os.MkdirAll(flat, 0o755)
	os.WriteFile(filepath.Join(flat, "a"), []byte("1234"), 0o644)
	os.WriteFile(filepath.Join(flat, "b"), []byte("5678"), 0o644)
	s, err := NewStore(filepath.Join(data, "cplane_store"), Options{FlatDir: flat, MaxTotalBytes: 6})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Put("a", []byte("9999"), "", PutCondition{}, nil); err != nil {
		t.Fatalf("same-size replacement: %v", err)
	}
	if _, err := s.Put("c", []byte("1"), "", PutCondition{}, nil); err == nil {
		t.Fatal("an upload growing an over-limit store succeeded")
	}
}

// index.json may come from a backup file someone else made: its names and digests must not
// lead out of the store.
func TestOpenRefusesAForgedIndex(t *testing.T) {
	good := Digest([]byte("x"))
	for name, files := range map[string]string{
		"path up":      `{"../../evil": {"current": {"digest": "` + good + `", "size": 1}}}`,
		"absolute":     `{"/evil": {"current": {"digest": "` + good + `", "size": 1}}}`,
		"nothing":      `{"a": null}`,
		"digest":       `{"a": {"current": {"digest": "sha256:../../../evil", "size": 1}}}`,
		"older digest": `{"a": {"current": {"digest": "` + good + `", "size": 1}, "history": [{"digest": "evil"}]}}`,
	} {
		t.Run(name, func(t *testing.T) {
			parent := t.TempDir()
			dir := filepath.Join(parent, "x", "store")
			blobs := filepath.Join(dir, blobsDir)
			if err := os.MkdirAll(blobs, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(blobs, good[len(DigestPrefix):]), []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, indexFile), []byte(`{"version": 1, "files": `+files+`}`), 0o644); err != nil {
				t.Fatal(err)
			}
			if _, err := NewStore(dir, Options{FlatDir: filepath.Join(parent, "x", "flat")}); err == nil || !strings.Contains(err.Error(), "index.json has") {
				t.Errorf("err = %v", err)
			}
			if left, _ := os.ReadDir(parent); len(left) != 1 {
				t.Errorf("written outside the store: %v", left)
			}
		})
	}
}

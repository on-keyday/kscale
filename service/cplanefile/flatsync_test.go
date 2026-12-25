package cplanefile

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// clearFlat does what `rm <flat>/*` does: the files go, dot names and directories stay.
func clearFlat(t *testing.T, flat string) {
	t.Helper()
	names, err := filepath.Glob(filepath.Join(flat, "[^.]*"))
	if err != nil || len(names) == 0 {
		t.Fatalf("nothing to clear in %s: %v", flat, err)
	}
	for _, p := range names {
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
}

func reopen(t *testing.T, dir, flat string, logs *bytes.Buffer) *Store {
	t.Helper()
	opts := Options{FlatDir: flat}
	if logs != nil {
		opts.Logger = logTo(logs)
	}
	s, err := NewStore(dir, opts)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func expectMarked(t *testing.T, s *Store, want bool) {
	t.Helper()
	if _, err := os.Stat(s.flatMarkPath()); (err == nil) != want {
		t.Fatalf("mark: %v, want present = %v", err, want)
	}
}

// A file that cannot be read does not keep the flat directory from being marked, so
// what the previous binary deletes later stays deleted.
func TestUnreadableFlatFileDoesNotPreventTheMark(t *testing.T) {
	data := t.TempDir()
	dir, flat := filepath.Join(data, "cplane_store"), filepath.Join(data, "cplane_files")
	prev, err := newPrevStore(flat)
	if err != nil {
		t.Fatal(err)
	}
	prev.Upload("lb.o", []byte("LB"))
	prev.Upload("x.o", []byte("X"))
	if err := os.Symlink(filepath.Join(data, "missing"), filepath.Join(flat, "ghost.o")); err != nil {
		t.Fatal(err)
	}
	s := reopen(t, dir, flat, nil)
	expectMarked(t, s, true)
	if err := prev.Delete("x.o"); err != nil {
		t.Fatal(err)
	}
	s = reopen(t, dir, flat, nil)
	expectContent(t, s, "lb.o", "LB")
	if _, err := s.Read("x.o"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("x.o after the previous binary deleted it: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(flat, "x.o")); !os.IsNotExist(err) {
		t.Fatalf("flat x.o was written back: %v", err)
	}
}

// A missing file that could not be written does prevent it.
func TestUnwrittenFlatFilePreventsTheMark(t *testing.T) {
	s, dir, flat := flatStore(t, nil)
	mustPut(t, s, "lb.o", "LB")
	mustPut(t, s, "x.o", "X")
	if err := os.WriteFile(s.blobPath(Digest([]byte("X"))), []byte("damaged"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(flat); err != nil {
		t.Fatal(err)
	}
	s = reopen(t, dir, flat, nil)
	expectMarked(t, s, false)
	s = reopen(t, dir, flat, nil)
	if _, ok := s.Stat("x.o"); !ok {
		t.Fatal("x.o was deleted because its file could not be written")
	}
	// A write of another name does not complete the directory. The one that repairs x.o,
	// by its content, by another one or by a delete, does, and marks it at once.
	mustPut(t, s, "y.o", "Y")
	expectMarked(t, s, false)
	for name, repair := range map[string]func(s *Store) error{
		"same content":  func(s *Store) error { _, err := s.Put("x.o", []byte("X"), "", PutCondition{}, nil); return err },
		"other content": func(s *Store) error { _, err := s.Put("x.o", []byte("X2"), "", PutCondition{}, nil); return err },
		"delete":        func(s *Store) error { return s.Delete("x.o", nil) },
	} {
		data := t.TempDir()
		if err := os.CopyFS(data, os.DirFS(filepath.Dir(dir))); err != nil {
			t.Fatal(err)
		}
		s := reopen(t, filepath.Join(data, "cplane_store"), filepath.Join(data, "cplane_files"), nil)
		expectMarked(t, s, false)
		if err := repair(s); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		expectMarked(t, s, true)
	}
}

// A dangling link in place of a stored file is replaced from the index: an operator who
// removes the file the log names must not delete the name with it.
func TestDanglingLinkOfAStoredFileIsReplaced(t *testing.T) {
	s, dir, flat := flatStore(t, nil)
	mustPut(t, s, "lb.o", "LB")
	mustPut(t, s, "x.o", "X")
	p := filepath.Join(flat, "lb.o")
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "missing"), p); err != nil {
		t.Fatal(err)
	}
	s = reopen(t, dir, flat, nil)
	if got := readFlat(t, flat, "lb.o"); got != "LB" {
		t.Fatalf("flat lb.o = %q", got)
	}
	if info, err := os.Lstat(p); err != nil || !info.Mode().IsRegular() {
		t.Fatalf("flat lb.o: %v, %v; want a regular file", info, err)
	}
	expectMarked(t, s, true)
}

// A blob damaged while the store runs is not written into the flat directory, where the
// next open would take it as new content.
func TestRefillDoesNotSpreadADamagedBlob(t *testing.T) {
	s, dir, flat := flatStore(t, nil)
	mustPut(t, s, "lb.o", "good")
	expectContent(t, s, "lb.o", "good") // verified once
	if err := os.WriteFile(s.blobPath(Digest([]byte("good"))), []byte("evil"), 0o644); err != nil {
		t.Fatal(err)
	}
	clearFlat(t, flat)
	mustPut(t, s, "x.o", "X")
	if _, err := os.Lstat(filepath.Join(flat, "lb.o")); !os.IsNotExist(err) {
		t.Fatalf("flat lb.o: %v, want it missing", err)
	}
	s = reopen(t, dir, flat, nil)
	if d, err := s.Current("lb.o"); err != nil || d.Digest != Digest([]byte("good")) {
		t.Fatalf("lb.o after a restart: %+v, %v", d, err)
	}
}

// Clearing the flat directory with a glob, which leaves the mark, deletes nothing:
// contents and history stay, and the files are written back.
func TestClearedFlatDirectoryDeletesNothing(t *testing.T) {
	for _, dotFile := range []bool{false, true} {
		s, dir, flat := flatStore(t, nil)
		mustPut(t, s, "lb.o", "v1")
		mustPut(t, s, "lb.o", "v2")
		mustPut(t, s, "x.o", "X")
		if dotFile { // the glob leaves it too
			mustPut(t, s, ".hidden", "H")
		}
		clearFlat(t, flat)
		var logs bytes.Buffer
		s = reopen(t, dir, flat, &logs)
		expectContent(t, s, "lb.o", "v2")
		expectContent(t, s, "x.o", "X")
		if _, _, err := s.ReadVersion("lb.o", Digest([]byte("v1"))); err != nil {
			t.Fatalf("history of lb.o: %v", err)
		}
		if readFlat(t, flat, "lb.o") != "v2" || readFlat(t, flat, "x.o") != "X" {
			t.Fatal("the flat files were not written back")
		}
		expectMarked(t, s, true)
		logged(t, &logs, "level=WARN", "was emptied")
	}
}

// Writing the files back after a clear may be cut off: the directory then holds some
// of them, and the next open must not take the others as deleted.
func TestInterruptedRewriteOfAClearedFlatDirectoryDeletesNothing(t *testing.T) {
	s, dir, flat := flatStore(t, nil)
	mustPut(t, s, "a.o", "A")
	mustPut(t, s, "b.o", "B")
	clearFlat(t, flat)
	// Stop at the first file renamed into the flat directory, as a crash would.
	type crash struct{}
	func() {
		defer func() {
			if r := recover(); r != (crash{}) {
				t.Fatalf("recovered %v, want the crash", r)
			}
		}()
		s.rename = func(oldpath, newpath string) error {
			if err := os.Rename(oldpath, newpath); err != nil {
				return err
			}
			if filepath.Dir(newpath) == flat {
				panic(crash{})
			}
			return nil
		}
		s.syncFlat()
	}()
	if names, _ := (&prevStore{dir: flat}).List(); len(names) != 1 {
		t.Fatalf("flat directory at the crash: %v, want one file", names)
	}
	s = reopen(t, dir, flat, nil)
	expectContent(t, s, "a.o", "A")
	expectContent(t, s, "b.o", "B")
}

// Files removed from the flat directory while the store runs were not deleted by a
// previous binary: the next write puts them back, so its own file is not left alone in
// the directory for the next open to take the others as deleted.
func TestWriteRestoresFilesRemovedWhileRunning(t *testing.T) {
	writes := map[string]func(s *Store) error{
		"upload": func(s *Store) error {
			_, err := s.Put("new.o", []byte("N"), "", PutCondition{}, nil)
			return err
		},
		"upload of the same content": func(s *Store) error {
			_, err := s.Put("lb.o", []byte("LB"), "", PutCondition{}, nil)
			return err
		},
		"delete": func(s *Store) error { return s.Delete("gone.o", nil) },
	}
	removals := map[string]func(t *testing.T, flat string){
		"files": clearFlat,
		"directory": func(t *testing.T, flat string) {
			if err := os.RemoveAll(flat); err != nil {
				t.Fatal(err)
			}
		},
	}
	for wname, write := range writes {
		for rname, remove := range removals {
			t.Run(wname+" after removing the "+rname, func(t *testing.T) {
				s, dir, flat := flatStore(t, nil)
				mustPut(t, s, "lb.o", "LB")
				mustPut(t, s, "x.o", "X")
				mustPut(t, s, "gone.o", "G")
				remove(t, flat)
				if err := write(s); err != nil {
					t.Fatal(err)
				}
				if readFlat(t, flat, "lb.o") != "LB" || readFlat(t, flat, "x.o") != "X" {
					t.Fatal("the flat files were not written back")
				}
				expectMarked(t, s, true)
				want := strings.Join(s.Names(), ",")
				s = reopen(t, dir, flat, nil)
				if got := strings.Join(s.Names(), ","); got != want {
					t.Fatalf("names after a restart: %s, want %s", got, want)
				}
			})
		}
	}
}

// A mark removed because a failed write could not be undone comes back with the next
// write that succeeds, so a rollback after it has its deletes honoured.
func TestNextWriteMarksTheFlatDirectoryAgain(t *testing.T) {
	s, dir, flat := flatStore(t, nil)
	mustPut(t, s, "lb.o", "LB")
	mustPut(t, s, "x.o", "X")
	s.rename = func(string, string) error { return errors.New("injected") }
	if err := s.Delete("lb.o", nil); err == nil {
		t.Fatal("Delete succeeded")
	}
	expectMarked(t, s, false)
	s.rename = os.Rename
	mustPut(t, s, "y.o", "Y")
	expectMarked(t, s, true)
	if got := readFlat(t, flat, "lb.o"); got != "LB" {
		t.Fatalf("flat lb.o = %q", got)
	}
	prev, _ := newPrevStore(flat)
	if err := prev.Delete("x.o"); err != nil {
		t.Fatal(err)
	}
	s = reopen(t, dir, flat, nil)
	if _, ok := s.Stat("x.o"); ok {
		t.Fatal("x.o, deleted by the previous binary, came back")
	}
}

// The previous binary can store a file under the mark's name while there is no mark.
// It is kept under another name instead of keeping the store from opening.
func TestFileWithTheMarksNameIsRenamed(t *testing.T) {
	data := t.TempDir()
	dir, flat := filepath.Join(data, "cplane_store"), filepath.Join(data, "cplane_files")
	prev, err := newPrevStore(flat)
	if err != nil {
		t.Fatal(err)
	}
	prev.Upload(flatMarkDir, []byte("mine"))
	prev.Upload(flatMarkDir+".uploaded", []byte("other"))
	var logs bytes.Buffer
	s := reopen(t, dir, flat, &logs)
	expectContent(t, s, flatMarkDir+".uploaded", "other")
	expectContent(t, s, flatMarkDir+".uploaded-2", "mine")
	expectMarked(t, s, true)
	logged(t, &logs, "level=WARN", "renamed", flatMarkDir+".uploaded-2")
	s = reopen(t, dir, flat, nil)
	if got := s.Names(); len(got) != 2 {
		t.Fatalf("names after a restart: %v", got)
	}
}

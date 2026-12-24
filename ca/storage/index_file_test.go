package storage

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/on-keyday/kscale/ca/storage/index"
)

var indexTestValid = ValidityInfo{NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}

// indexEnv is a storage with the blobs "a" and "b", both "first".
type indexEnv struct {
	dir string
	st  *dirStorage
	id  ManagerID
}

func newIndexEnv(t *testing.T) *indexEnv {
	t.Helper()
	e := &indexEnv{dir: t.TempDir(), id: NewManagerID([16]byte{1})}
	e.st = openContentTest(t, e.dir)
	for _, name := range []string{"a", "b"} {
		if err := e.st.SaveBlob(e.id, name, indexTestValid, []byte("first")); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

func (e *indexEnv) index(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(e.dir, indexName))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (e *indexEnv) setIndex(t *testing.T, b []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(e.dir, indexName), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// failIndexWrites makes every write of a whole index stop half way with err.
func failIndexWrites(t *testing.T, err error) (restore func()) {
	prev := writeTemp
	restore = func() { writeTemp = prev }
	t.Cleanup(restore)
	writeTemp = func(f *os.File, data []byte) error {
		if filepath.Base(f.Name()) != indexTempName {
			return prev(f, data)
		}
		f.Write(data[:len(data)/2])
		return err
	}
	return restore
}

// Whatever a stop leaves of the write of an index, index.dat is the index before it. A write
// that failed leaves no file behind, and the storage goes on.
func TestIndexWriteCut(t *testing.T) {
	e := newIndexEnv(t)
	before, counter := e.index(t), e.st.GetRecordCounter()
	restore := failIndexWrites(t, errors.New("write cut"))
	for name, change := range map[string]func() error{
		"save":   func() error { return e.st.SaveBlob(e.id, "c", indexTestValid, []byte("lost")) },
		"update": func() error { return e.st.UpdateBlob(e.id, "a", indexTestValid, []byte("lost")) },
	} {
		if err := change(); err == nil {
			t.Fatalf("%s: succeeded", name)
		}
		if !bytes.Equal(e.index(t), before) || e.st.GetRecordCounter() != counter {
			t.Fatalf("%s: the index changed", name)
		}
		if got := names(t, e.dir); len(got) != 3 {
			t.Fatalf("%s left %v", name, got)
		}
	}
	restore()
	// A stop, unlike an error, leaves the cut file.
	if err := os.WriteFile(filepath.Join(e.dir, indexTempName), before[:50], 0o600); err != nil {
		t.Fatal(err)
	}
	st := openContentTest(t, e.dir)
	wantBlob(t, st, e.id, "a", "first")
	if err := st.UpdateBlob(e.id, "a", indexTestValid, []byte("second")); err != nil {
		t.Fatal(err)
	}
	wantBlob(t, openContentTest(t, e.dir), e.id, "a", "second")
	if got := names(t, e.dir); len(got) != 3 {
		t.Fatalf("left %v", got)
	}
}

// When the directory cannot be synced after the rename, either index may be on the disk: the
// files of both stay, and the storage writes on from the one that is there.
func TestIndexWriteInDoubt(t *testing.T) {
	t.Run("I/O error", func(t *testing.T) { testIndexWriteInDoubt(t, errors.New("I/O error")) })
	t.Run("no space", func(t *testing.T) { testIndexWriteInDoubt(t, syscall.ENOSPC) })
}

func testIndexWriteInDoubt(t *testing.T, syncErr error) {
	e := newIndexEnv(t)
	prev, syncs := syncStorageDir, 0
	defer func() { syncStorageDir = prev }()
	syncStorageDir = func(d *os.Root) error {
		if syncs++; syncs == 2 { // the first is the content's
			return syncErr
		}
		return prev(d)
	}
	if err := e.st.UpdateBlob(e.id, "a", indexTestValid, []byte("second")); !errors.Is(err, errIndexInDoubt) {
		t.Fatalf("update: %v", err)
	}
	wantBlob(t, e.st, e.id, "a", "first")
	if err := e.st.UpdateBlob(e.id, "b", indexTestValid, []byte("second")); err != nil {
		t.Fatal(err)
	}
	st := openContentTest(t, e.dir)
	wantBlob(t, st, e.id, "a", "second")
	wantBlob(t, st, e.id, "b", "second")
	if n, err := RemoveUnreferencedFiles(st); n != 1 || err != nil { // the first content of "a"
		t.Fatalf("removed %d, %v", n, err)
	}
	wantBlob(t, st, e.id, "a", "second")
}

// A control plane from before index.dat was replaced as a whole stopped between its two
// writes. That index did not open.
func TestOpenIndexCutBetweenRecordAndHeader(t *testing.T) {
	e := newIndexEnv(t)
	before := e.index(t)
	header := before[:index.IndexFileHeaderSize]
	if err := e.st.SaveBlob(e.id, "c", indexTestValid, []byte("third")); err != nil {
		t.Fatal(err)
	}
	appended := e.index(t)
	withHeader := func(b []byte) []byte { return append(bytes.Clone(header), b[index.IndexFileHeaderSize:]...) }

	for name, b := range map[string][]byte{
		"record whole":    withHeader(appended),
		"record cut":      withHeader(appended[:len(appended)-10]),
		"record's header": withHeader(appended[:len(before)+5]),
		"zeros":           append(bytes.Clone(before), make([]byte, 100)...),
	} {
		t.Run("append, "+name, func(t *testing.T) {
			e.setIndex(t, b)
			st := openContentTest(t, e.dir)
			if !bytes.Equal(e.index(t), before) {
				t.Fatal("not the index before the append")
			}
			wantBlob(t, st, e.id, "b", "first")
			if err := st.SaveBlob(e.id, "d", indexTestValid, []byte("saved")); err != nil {
				t.Fatal(err)
			}
			wantBlob(t, openContentTest(t, e.dir), e.id, "d", "saved")
		})
	}

	t.Run("rewrite", func(t *testing.T) {
		e := newIndexEnv(t)
		old := e.index(t)
		if err := e.st.UpdateBlob(e.id, "a", indexTestValid, []byte("second")); err != nil {
			t.Fatal(err)
		}
		counter := e.st.GetRecordCounter()
		e.setIndex(t, append(bytes.Clone(old[:index.IndexFileHeaderSize]), e.index(t)[index.IndexFileHeaderSize:]...))
		for range 2 { // repaired, and then as any other
			st := openContentTest(t, e.dir)
			wantBlob(t, st, e.id, "a", "second")
			if got := st.GetRecordCounter(); got != counter {
				t.Fatalf("record counter %d, want %d", got, counter)
			}
		}
		// A header two changes behind is no single stop.
		st := openContentTest(t, e.dir)
		if err := st.UpdateBlob(e.id, "a", indexTestValid, []byte("third")); err != nil {
			t.Fatal(err)
		}
		e.setIndex(t, append(bytes.Clone(old[:index.IndexFileHeaderSize]), e.index(t)[index.IndexFileHeaderSize:]...))
		if _, err := NewDirStorage(e.dir, time.Now, testKey()); err == nil || !strings.Contains(err.Error(), "record counter mismatch") {
			t.Fatalf("an old header: %v", err)
		}
	})

	t.Run("creation", func(t *testing.T) {
		e := &indexEnv{dir: t.TempDir()}
		e.setIndex(t, make([]byte, index.IndexFileHeaderSize))
		openContentTest(t, e.dir)
		openContentTest(t, e.dir)
	})
}

// What no stop leaves is still refused: a record or two missing at the end, a damaged record,
// another key.
func TestOpenIndexRefusesDamage(t *testing.T) {
	e := newIndexEnv(t)
	whole := e.index(t)
	recLen := (len(whole) - index.IndexFileHeaderSize) / 2
	damaged := bytes.Clone(whole)
	damaged[index.IndexFileHeaderSize+recLen/2] ^= 1
	badHeader := bytes.Clone(whole)
	badHeader[20] ^= 1
	for name, b := range map[string][]byte{
		"last record gone": whole[:len(whole)-recLen],
		"last record cut":  whole[:len(whole)-3],
		"first damaged":    damaged,
		"header damaged":   badHeader,
		"short":            whole[:20],
	} {
		e.setIndex(t, b)
		if _, err := NewDirStorage(e.dir, time.Now, testKey()); err == nil {
			t.Errorf("%s: opened", name)
		}
		if !bytes.Equal(e.index(t), b) {
			t.Errorf("%s: the refused index was changed", name)
		}
	}
	e.setIndex(t, whole)
	if _, err := NewDirStorage(e.dir, time.Now, make([]byte, 32)); err == nil {
		t.Error("opened with another key")
	}
}

// On a full disk nothing new is saved, but a record can be deleted (a revoke), and the next
// start sees it.
func TestDeleteOnFullDisk(t *testing.T) {
	e := newIndexEnv(t)
	restore := failIndexWrites(t, &os.PathError{Op: "write", Path: indexTempName, Err: syscall.ENOSPC})
	if err := e.st.SaveBlob(e.id, "c", indexTestValid, []byte("x")); !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("save: %v", err)
	}
	if err := e.st.DeleteBlob(e.id, "a"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	restore()
	st := openContentTest(t, e.dir)
	if _, err := st.LoadBlob(e.id, "a"); !errors.Is(err, ErrNotExist) {
		t.Fatalf("the deleted record: %v", err)
	}
	wantBlob(t, st, e.id, "b", "first")
}

// A write in place that fails part way is undone: the storage and the next start go on with
// the index before it.
func TestRewriteInPlaceFails(t *testing.T) {
	for _, header := range []bool{false, true} {
		e := newIndexEnv(t)
		before := e.index(t)
		restore := failIndexWrites(t, syscall.ENOSPC)
		prev, failed := writeIndexAt, false
		writeIndexAt = func(f *os.File, b []byte, off int64) (int, error) {
			if !failed && (off == 0) == header {
				failed = true
				f.WriteAt(b[:len(b)/2], off)
				return len(b) / 2, errors.New("I/O error")
			}
			return prev(f, b, off)
		}
		err := e.st.DeleteBlob(e.id, "a")
		writeIndexAt = prev
		restore()
		if err == nil || !failed {
			t.Fatalf("delete: %v, write failed: %v", err, failed)
		}
		if !bytes.Equal(e.index(t), before) {
			t.Fatal("the failed write was not undone")
		}
		if err := e.st.UpdateBlob(e.id, "b", indexTestValid, []byte("second")); err != nil {
			t.Fatal(err)
		}
		st := openContentTest(t, e.dir)
		wantBlob(t, st, e.id, "a", "first")
		wantBlob(t, st, e.id, "b", "second")
	}
}

// Only files that no record names, or a revoked one, go. An expired record's stays.
func TestRemoveUnreferencedFiles(t *testing.T) {
	e := newIndexEnv(t)
	if err := e.st.SaveBlob(e.id, "expired", expiredBlob, []byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := e.st.DeleteBlob(e.id, "a"); err != nil {
		t.Fatal(err)
	}
	next := fileName(e.st.fileCounter)
	for _, n := range []string{fileName(0), next, "file_x", "other"} { // file_0 was "a"'s
		if err := os.WriteFile(filepath.Join(e.dir, n), []byte("left"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	st := openContentTest(t, e.dir)
	if n, err := RemoveUnreferencedFiles(st); n != 2 || err != nil {
		t.Fatalf("removed %d, %v; have %v", n, err, names(t, e.dir))
	}
	if got := strings.Join(names(t, e.dir), " "); got != "file_1 file_2 file_x index.dat other" {
		t.Fatalf("have %s", got)
	}
	// What an older control plane does for its next save.
	f, err := os.OpenFile(filepath.Join(e.dir, next), os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	wantBlob(t, st, e.id, "b", "first")
}

var expiredBlob = ValidityInfo{NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: time.Now().Add(-time.Hour)}

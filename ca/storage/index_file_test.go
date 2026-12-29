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

// wantHeader checks index.dat as an older control plane does, which repairs nothing.
func (e *indexEnv) wantHeader(t *testing.T) {
	t.Helper()
	b := e.index(t)
	header, err := openHeader(b, len(b), testKey())
	if err != nil {
		t.Fatalf("header: %v", err)
	}
	f, err := os.Open(filepath.Join(e.dir, indexName))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	_, _, _, _, _, _, records, _, err := loadIndex(f, testKey(), time.Now(), 0, serialsPerManager{}, revokedRecords{})
	if err != nil || header < records {
		t.Fatalf("header with counter %d, records up to %d, %v", header, records, err)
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
// that failed leaves no file behind but the reserve, and the storage goes on.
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

// An empty index beside the files of records was lost. A new one would hide them.
func TestOpenIndexRefusesBlankBesideRecords(t *testing.T) {
	e := newIndexEnv(t)
	for _, b := range [][]byte{nil, make([]byte, index.IndexFileHeaderSize)} {
		e.setIndex(t, b)
		if found, lost, err := RecordFiles(e.dir); !found || !lost || err != nil {
			t.Errorf("%d bytes: found %v, lost %v, %v", len(b), found, lost, err)
		}
		if _, err := NewDirStorage(e.dir, time.Now, testKey()); err == nil {
			t.Errorf("%d bytes: opened", len(b))
		}
		if !bytes.Equal(e.index(t), b) {
			t.Errorf("%d bytes: the refused index was changed", len(b))
		}
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, indexName), make([]byte, index.IndexFileHeaderSize), 0o600); err != nil {
		t.Fatal(err)
	}
	if found, lost, err := RecordFiles(dir); found || lost || err != nil {
		t.Errorf("a creation that was cut: found %v, lost %v, %v", found, lost, err)
	}
}

// A save that is left in doubt again and again does not make the index longer.
func TestSaveInDoubtDoesNotGrowIndex(t *testing.T) {
	for _, undone := range []bool{true, false} {
		e := newIndexEnv(t)
		size, counter := len(e.index(t)), e.st.GetRecordCounter()
		prev, syncs := syncStorageDir, 0
		t.Cleanup(func() { syncStorageDir = prev })
		syncStorageDir = func(d *os.Root) error { // of the content, the index, the index put back
			if syncs++; syncs%3 == 2 || (syncs%3 == 0 && !undone) {
				return errors.New("I/O error")
			}
			return prev(d)
		}
		for range 3 {
			if err := e.st.SaveBlob(e.id, "c", indexTestValid, []byte("x")); err == nil || errors.Is(err, errIndexInDoubt) == undone {
				t.Fatalf("undone %v: %v", undone, err)
			}
			if got := len(e.index(t)); got != size || e.st.GetRecordCounter() != counter {
				t.Fatalf("undone %v: the index has %d bytes, want %d", undone, got, size)
			}
		}
		if got := len(names(t, e.dir)); undone && got != 3 {
			t.Fatalf("%d files", got)
		}
		syncStorageDir = prev
		if err := e.st.SaveBlob(e.id, "c", indexTestValid, []byte("saved")); err != nil {
			t.Fatal(err)
		}
		wantBlob(t, openContentTest(t, e.dir), e.id, "c", "saved")
	}
}

// The repair of an index at the start needs no space.
func TestRepairIndexOnFullDisk(t *testing.T) {
	for name, change := range map[string]func(*indexEnv) error{
		"append":  func(e *indexEnv) error { return e.st.SaveBlob(e.id, "c", indexTestValid, []byte("x")) },
		"rewrite": func(e *indexEnv) error { return e.st.DeleteBlob(e.id, "a") },
	} {
		t.Run(name, func(t *testing.T) {
			e := newIndexEnv(t)
			header := e.index(t)[:index.IndexFileHeaderSize]
			if err := change(e); err != nil {
				t.Fatal(err)
			}
			e.setIndex(t, append(header, e.index(t)[index.IndexFileHeaderSize:]...))
			failIndexWrites(t, syscall.ENOSPC)
			for range 2 {
				st := openContentTest(t, e.dir)
				if _, err := st.GetBlobRawIndex(e.id, "a"); errors.Is(err, ErrNotExist) != (name == "rewrite") {
					t.Fatalf("record a: %v", err)
				}
				wantBlob(t, st, e.id, "b", "first")
			}
		})
	}
}

// A write in place is cut and cannot be undone, or its sync fails. The next change, or the
// cleanup, does not carry the damage on, and a backup does not take it.
func TestRewriteInPlaceLeavesDamage(t *testing.T) {
	next := map[string]func(*indexEnv) error{
		"update":  func(e *indexEnv) error { return e.st.UpdateBlob(e.id, "b", indexTestValid, []byte("second")) },
		"save":    func(e *indexEnv) error { return e.st.SaveBlob(e.id, "c", indexTestValid, []byte("x")) },
		"cleanup": func(e *indexEnv) error { return e.st.DeleteExpired(time.Now()) },
		"delete":  func(e *indexEnv) error { return e.st.DeleteBlob(e.id, "b") },
	}
	for name, change := range next {
		for _, full := range []bool{false, true} { // the disk, still, at that change
			for _, syncFails := range []bool{false, true} {
				if full && (name == "update" || name == "save") {
					continue // needs space for the content
				}
				e := newIndexEnv(t)
				restore := failIndexWrites(t, syscall.ENOSPC)
				prevWrite, prevSync, writes := writeIndexAt, syncIndexInPlace, 0
				if syncFails {
					syncIndexInPlace = func(f *os.File) error {
						// What the disk may be left with.
						f.WriteAt(make([]byte, 20), index.IndexFileHeaderSize+50)
						return errors.New("I/O error")
					}
				} else {
					writeIndexAt = func(f *os.File, b []byte, off int64) (int, error) {
						if writes++; writes == 1 {
							f.WriteAt(b[:len(b)/2], off)
						}
						return 0, errors.New("I/O error")
					}
				}
				err := e.st.DeleteBlob(e.id, "a")
				writeIndexAt, syncIndexInPlace = prevWrite, prevSync
				if !full {
					restore()
				}
				what := name
				if !errors.Is(err, errIndexInDoubt) {
					t.Fatalf("%s: delete: %v", what, err)
				}
				if _, err := NewDirStorage(copyWithIndex(t, e, e.index(t)), time.Now, testKey()); err == nil {
					t.Fatalf("%s: index.dat is not damaged, so this tests nothing", what)
				}
				files, err := SnapshotDir(e.st)
				if err != nil {
					t.Fatal(err)
				}
				wantBlob(t, openContentTest(t, copyWithIndex(t, e, files[indexName])), e.id, "b", "first")

				if err := change(e); err != nil {
					t.Fatalf("%s, full %v: %v", what, full, err)
				}
				restore()
				e.wantHeader(t)
				st := openContentTest(t, e.dir)
				_, err = st.LoadBlob(e.id, "a")
				if syncFails != errors.Is(err, ErrNotExist) {
					t.Fatalf("%s, sync fails %v: record a: %v", what, syncFails, err)
				}
				if name == "delete" {
					if _, err := st.LoadBlob(e.id, "b"); !errors.Is(err, ErrNotExist) {
						t.Fatalf("%s, full %v: record b: %v", what, full, err)
					}
					continue
				}
				want := "first"
				if name == "update" {
					want = "second"
				}
				wantBlob(t, st, e.id, "b", want)
			}
		}
	}
}

// An index that gets shorter, as putting back the one before an appended record does, is synced
// before it is truncated. What the disk has at that point is an index a start opens, and when
// that sync fails the storage does not forget what index.dat should hold.
func TestRewriteInPlaceSyncsBeforeShortening(t *testing.T) {
	for _, syncFails := range []bool{false, true} {
		e := newIndexEnv(t)
		before := e.index(t)
		// As in TestSaveInDoubtThatCannotBeUndone: index.dat has the record, its names did not
		// get on the disk, and the index before it could not be written back. The storage keeps
		// that one in mind, and index.dat is one record longer than it.
		prevDir, prevTemp, prevAt := syncStorageDir, writeTemp, writeIndexAt
		inDoubt := false
		syncStorageDir = func(d *os.Root) error {
			if !bytes.Equal(e.index(t), before) { // the record is in the file
				inDoubt = true
				return errors.New("I/O error")
			}
			return prevDir(d)
		}
		writeTemp = func(f *os.File, data []byte) error {
			if inDoubt {
				return syscall.ENOSPC
			}
			return prevTemp(f, data)
		}
		writeIndexAt = func(*os.File, []byte, int64) (int, error) { return 0, errors.New("I/O error") }
		if err := e.st.SaveBlob(e.id, "c", indexTestValid, []byte("x")); !errors.Is(err, errIndexInDoubt) {
			t.Fatalf("save: %v", err)
		}
		syncStorageDir, writeTemp, writeIndexAt = prevDir, prevTemp, prevAt
		if len(e.index(t)) <= len(before) || !bytes.Equal(e.st.intactIndex, before) {
			t.Fatalf("setup: index.dat has %d bytes, want more than %d; the index kept in mind has %d", len(e.index(t)), len(before), len(e.st.intactIndex))
		}

		// The cleanup puts the index back, on a full disk. Only the sync that has to come before
		// the Truncate fails.
		restore := failIndexWrites(t, syscall.ENOSPC)
		prevSync, syncs := syncIndexInPlace, 0
		var atSync []byte
		syncIndexInPlace = func(f *os.File) error {
			info, err := f.Stat()
			if err != nil {
				return err
			}
			if info.Size() <= int64(len(before)) {
				return prevSync(f) // the file is as short as the index it holds
			}
			syncs++
			if syncs == 1 {
				if atSync, err = readIndex(f); err != nil {
					t.Fatal(err)
				}
			}
			if syncFails && syncs == 1 {
				return errors.New("I/O error")
			}
			return prevSync(f)
		}
		err := e.st.DeleteExpired(time.Now())
		syncIndexInPlace = prevSync
		restore()

		if syncs == 0 {
			t.Fatal("index.dat was shortened without a sync")
		}
		// What a stop there leaves is one record after those its header was written for, which
		// openIndex drops.
		if len(atSync) <= len(before) {
			t.Fatalf("at that sync index.dat has %d bytes, want more than %d", len(atSync), len(before))
		}
		st := openContentTest(t, copyWithIndex(t, e, atSync))
		wantBlob(t, st, e.id, "b", "first")
		if _, err := st.LoadBlob(e.id, "c"); !errors.Is(err, ErrNotExist) {
			t.Fatalf("the record after the header: %v", err)
		}

		if syncFails {
			if !errors.Is(err, errIndexInDoubt) {
				t.Fatalf("cleanup: %v", err)
			}
			if !bytes.Equal(e.st.intactIndex, before) {
				t.Fatalf("the storage forgot its index after a sync that failed: it keeps %d bytes", len(e.st.intactIndex))
			}
		} else if err != nil {
			t.Fatalf("cleanup: %v", err)
		}

		// The next cleanup writes the index, and index.dat is one whose header is for its size.
		if err := e.st.DeleteExpired(time.Now()); err != nil {
			t.Fatalf("cleanup again: %v", err)
		}
		if got := e.index(t); !bytes.Equal(got, before) {
			t.Fatalf("index.dat has %d bytes, want the %d of the index before the record", len(got), len(before))
		}
		if e.st.intactIndex != nil {
			t.Fatal("index.dat was written, and the storage still holds it in memory")
		}
		st = openContentTest(t, e.dir)
		wantBlob(t, st, e.id, "a", "first")
		wantBlob(t, st, e.id, "b", "first")
		if _, err := st.LoadBlob(e.id, "c"); !errors.Is(err, ErrNotExist) {
			t.Fatalf("the record that was not saved: %v", err)
		}
	}
}

// copyWithIndex copies the files of e's storage and puts index beside them.
func copyWithIndex(t *testing.T, e *indexEnv, index []byte) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(e.dir)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, indexName), index, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// The repair counts only once its directory is synced: until then a power loss may bring the
// damaged file back.
func TestRepairIndexIsRetriedUntilSynced(t *testing.T) {
	e := newIndexEnv(t)
	restore := failIndexWrites(t, syscall.ENOSPC)
	prevSync := syncIndexInPlace
	syncIndexInPlace = func(*os.File) error { return errors.New("I/O error") }
	err := e.st.DeleteBlob(e.id, "a")
	syncIndexInPlace = prevSync
	restore()
	if !errors.Is(err, errIndexInDoubt) {
		t.Fatalf("delete: %v", err)
	}
	prev, syncs := syncStorageDir, 0
	t.Cleanup(func() { syncStorageDir = prev })
	syncStorageDir = func(d *os.Root) error {
		if syncs++; syncs <= 2 {
			return errors.New("I/O error")
		}
		return prev(d)
	}
	for i := range 4 {
		if err := e.st.DeleteExpired(time.Now()); (err != nil) != (i < 2) {
			t.Fatalf("cleanup %d: %v", i, err)
		}
	}
	if syncs != 3 {
		t.Fatalf("%d repairs, want 3", syncs)
	}
	e.wantHeader(t)
}

// A save is undone after an update was left in doubt, whose record is ahead of the counter.
func TestUndoneSaveAfterUpdateInDoubt(t *testing.T) {
	e := newIndexEnv(t)
	prev, syncs := syncStorageDir, 0
	t.Cleanup(func() { syncStorageDir = prev })
	syncStorageDir = func(d *os.Root) error { // each time of the content, then of the index
		if syncs++; syncs == 2 || syncs == 4 {
			return errors.New("I/O error")
		}
		return prev(d)
	}
	if err := e.st.UpdateBlob(e.id, "a", indexTestValid, []byte("second")); !errors.Is(err, errIndexInDoubt) {
		t.Fatalf("update: %v", err)
	}
	if err := e.st.SaveBlob(e.id, "c", indexTestValid, []byte("x")); err == nil || errors.Is(err, errIndexInDoubt) {
		t.Fatalf("save: %v", err)
	}
	e.wantHeader(t)
	wantBlob(t, openContentTest(t, e.dir), e.id, "a", "second")
}

// A blob that is deleted and saved again under its name, as the CA's record of a replaced
// certificate is with every replacement, does not make the index grow.
func TestSaveBlobReusesItsRevokedRecord(t *testing.T) {
	e := newIndexEnv(t)
	if err := e.st.DeleteBlob(e.id, "a"); err != nil {
		t.Fatal(err)
	}
	size := len(e.index(t))
	for i, content := range []string{"one", "two", "three", "four"} {
		if i%2 == 1 { // what is reused is known after a restart too
			e.st = openContentTest(t, e.dir)
		}
		if err := e.st.SaveBlob(e.id, "a", indexTestValid, []byte(content)); err != nil {
			t.Fatal(err)
		}
		e.wantHeader(t)
		wantBlob(t, e.st, e.id, "a", content)
		wantBlob(t, openContentTest(t, e.dir), e.id, "a", content)
		wantBlob(t, openContentTest(t, e.dir), e.id, "b", "first")
		if err := e.st.DeleteBlob(e.id, "a"); err != nil {
			t.Fatal(err)
		}
		if i == 1 {
			// The revoked record is not for another name, nor for another manager.
			other := NewManagerID([16]byte{2})
			if err := errors.Join(e.st.SaveBlob(e.id, "c", indexTestValid, []byte("other")), e.st.SaveBlob(other, "a", indexTestValid, []byte("other"))); err != nil {
				t.Fatal(err)
			}
			if got := len(e.index(t)); got <= size {
				t.Fatal("another blob took the record")
			}
			size = len(e.index(t))
			wantBlob(t, openContentTest(t, e.dir), other, "a", "other")
		}
		if got := len(e.index(t)); got != size {
			t.Fatalf("round %d: the index has %d bytes, want %d", i, got, size)
		}
		if _, err := openContentTest(t, e.dir).LoadBlob(e.id, "a"); !errors.Is(err, ErrNotExist) {
			t.Fatalf("round %d: deleted, but: %v", i, err)
		}
	}
}

// A save into a revoked record that fails leaves the record revoked, and can be repeated.
func TestSaveBlobIntoRevokedRecordFails(t *testing.T) {
	e := newIndexEnv(t)
	if err := e.st.DeleteBlob(e.id, "a"); err != nil {
		t.Fatal(err)
	}
	before, files := e.index(t), len(names(t, e.dir))
	restore := failIndexWrites(t, errors.New("write cut"))
	if err := e.st.SaveBlob(e.id, "a", indexTestValid, []byte("lost")); err == nil {
		t.Fatal("succeeded")
	}
	restore()
	if !bytes.Equal(e.index(t), before) || len(names(t, e.dir)) != files {
		t.Fatalf("the failed save left something: %v", names(t, e.dir))
	}
	if err := e.st.SaveBlob(e.id, "a", indexTestValid, []byte("again")); err != nil {
		t.Fatal(err)
	}
	wantBlob(t, openContentTest(t, e.dir), e.id, "a", "again")
	if len(e.index(t)) != len(before) {
		t.Fatal("the index grew")
	}
}

// When it is in doubt whether a save into a revoked record reached the disk, the revoked
// record is put back: the storage does not know the new one, so nothing would revoke it.
func TestSaveBlobIntoRevokedRecordInDoubt(t *testing.T) {
	e := newIndexEnv(t)
	if err := e.st.DeleteBlob(e.id, "a"); err != nil {
		t.Fatal(err)
	}
	before := e.index(t)
	prev, syncs := syncStorageDir, 0
	defer func() { syncStorageDir = prev }()
	syncStorageDir = func(d *os.Root) error {
		if syncs++; syncs == 2 { // the first is the content's
			return errors.New("I/O error")
		}
		return prev(d)
	}
	if err := e.st.SaveBlob(e.id, "a", indexTestValid, []byte("doubt")); err == nil || syncs < 3 {
		t.Fatalf("%v after %d syncs", err, syncs)
	}
	if !bytes.Equal(e.index(t), before) {
		t.Fatal("the index is not the one before the save")
	}
	if err := e.st.SaveBlob(e.id, "b", indexTestValid, []byte("x")); !errors.Is(err, ErrExist) {
		t.Fatal(err)
	}
	if _, err := openContentTest(t, e.dir).LoadBlob(e.id, "a"); !errors.Is(err, ErrNotExist) {
		t.Fatalf("after a restart: %v", err)
	}
}

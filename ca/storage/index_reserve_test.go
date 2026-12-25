package storage

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/on-keyday/kscale/ca/storage/index"
)

// fillDisk makes the disk full: a write to the new index gets no space beyond what that
// file already has.
func fillDisk(t *testing.T) (restore func()) {
	t.Helper()
	prev := writeTemp
	restore = func() { writeTemp = prev }
	t.Cleanup(restore)
	writeTemp = func(f *os.File, data []byte) error {
		if filepath.Base(f.Name()) != indexTempName {
			return prev(f, data)
		}
		info, err := f.Stat()
		if err != nil {
			return err
		}
		at, err := f.Seek(0, io.SeekCurrent)
		if err != nil {
			return err
		}
		if room := info.Size() - at; room < int64(len(data)) {
			f.Write(data[:room])
			return syscall.ENOSPC
		}
		return prev(f, data)
	}
	return restore
}

// The process stops in the middle of a revocation on a full disk. The next start opens the
// index, and the records are those from before the revocation or after it.
func TestStopDuringDeleteOnFullDisk(t *testing.T) {
	for name, prepare := range map[string]func(*indexEnv) error{
		"after a save":    func(e *indexEnv) error { return nil },
		"after an update": func(e *indexEnv) error { return e.st.UpdateBlob(e.id, "b", indexTestValid, []byte("first")) },
		"after a delete": func(e *indexEnv) error {
			return errors.Join(e.st.SaveBlob(e.id, "c", indexTestValid, []byte("x")), e.st.DeleteBlob(e.id, "c"))
		},
		"after a restart": func(e *indexEnv) error {
			e.st = openContentTest(t, e.dir)
			return e.st.DeleteExpired(time.Now()) // as the control plane does every minute
		},
		"after a restart, before a cleanup": func(e *indexEnv) error {
			e.st = openContentTest(t, e.dir)
			return nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newIndexEnv(t)
			if err := prepare(e); err != nil {
				t.Fatal(err)
			}
			fillDisk(t)
			var atStop []byte
			prev := writeIndexAt
			t.Cleanup(func() { writeIndexAt = prev })
			writeIndexAt = func(f *os.File, b []byte, off int64) (int, error) {
				if atStop == nil {
					f.WriteAt(b[:len(b)/2], off)
					atStop = e.index(t)
				}
				return prev(f, b, off)
			}
			if err := e.st.DeleteBlob(e.id, "a"); err != nil {
				t.Fatal(err)
			}
			if atStop == nil {
				atStop = e.index(t)
			}
			st, err := NewDirStorage(copyWithIndex(t, e, atStop), time.Now, testKey())
			if err != nil {
				t.Fatalf("the next start: %v", err)
			}
			defer st.Close()
			wantBlob(t, st.(*dirStorage), e.id, "b", "first")
		})
	}
}

// A save is left in doubt and the index before it cannot be written back. The next tries do
// not add to a record that the storage does not know, and the cleanup takes it out.
func TestSaveInDoubtThatCannotBeUndone(t *testing.T) {
	for name, undoErr := range map[string]error{"I/O error": errors.New("I/O error"), "full disk": syscall.ENOSPC} {
		t.Run(name, func(t *testing.T) {
			e := newIndexEnv(t)
			before := e.index(t)
			recLen := (len(before) - index.IndexFileHeaderSize) / 2
			prevSync, prevWrite, prevAt := syncStorageDir, writeTemp, writeIndexAt
			restore := func() { syncStorageDir, writeTemp, writeIndexAt = prevSync, prevWrite, prevAt }
			t.Cleanup(restore)
			for try := range 4 {
				inDoubt, atStart := false, e.index(t)
				syncStorageDir = func(d *os.Root) error {
					if !bytes.Equal(e.index(t), atStart) { // not the content's
						inDoubt = true
						return errors.New("I/O error")
					}
					return prevSync(d)
				}
				writeTemp = func(f *os.File, data []byte) error {
					if inDoubt {
						return undoErr
					}
					return prevWrite(f, data)
				}
				writeIndexAt = func(*os.File, []byte, int64) (int, error) { return 0, errors.New("I/O error") }
				if err := e.st.SaveBlob(e.id, "c", indexTestValid, []byte("x")); !errors.Is(err, errIndexInDoubt) {
					t.Fatalf("try %d: %v", try, err)
				}
				if got := len(e.index(t)); got > len(before)+recLen {
					t.Fatalf("try %d: the index has %d bytes, from %d with records of %d", try, got, len(before), recLen)
				}
			}
			restore()
			if err := e.st.DeleteExpired(time.Now()); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(e.index(t), before) {
				t.Fatal("the cleanup did not put the index back")
			}
			if err := e.st.SaveBlob(e.id, "c", indexTestValid, []byte("saved")); err != nil {
				t.Fatal(err)
			}
			wantBlob(t, openContentTest(t, e.dir), e.id, "c", "saved")
		})
	}
}

// A file that only an index still on the disk may name stays until the directory is synced.
func TestRemoveUnreferencedFilesSyncsFirst(t *testing.T) {
	e := newIndexEnv(t)
	left := filepath.Join(e.dir, fileName(e.st.fileCounter))
	if err := os.WriteFile(left, []byte("left"), 0o600); err != nil {
		t.Fatal(err)
	}
	prev := syncStorageDir
	defer func() { syncStorageDir = prev }()
	syncStorageDir = func(*os.Root) error { return errors.New("I/O error") }
	if n, err := RemoveUnreferencedFiles(e.st); n != 0 || err == nil {
		t.Fatalf("removed %d, %v", n, err)
	}
	if _, err := os.Stat(left); err != nil {
		t.Fatal(err)
	}
	syncStorageDir = prev
	if n, err := RemoveUnreferencedFiles(e.st); n != 1 || err != nil {
		t.Fatalf("removed %d, %v", n, err)
	}
}

// Each change of a history, cut between the record and the header as an older control plane
// or a write in place leaves it, is repaired to the state before it or after it.
func TestRepairOfEveryCutInAHistory(t *testing.T) {
	e := newIndexEnv(t)
	prev := syncStorageDir
	t.Cleanup(func() { syncStorageDir = prev })
	inDoubt := func(change func() error) func() error {
		return func() error {
			syncs := 0
			syncStorageDir = func(d *os.Root) error {
				if syncs++; syncs == 2 {
					return errors.New("I/O error")
				}
				return prev(d)
			}
			defer func() { syncStorageDir = prev }()
			if err := change(); err == nil {
				return errors.New("was not in doubt")
			}
			return nil
		}
	}
	update := func(name string) func() error {
		return func() error { return e.st.UpdateBlob(e.id, name, indexTestValid, []byte("new")) }
	}
	save := func(name string) func() error {
		return func() error { return e.st.SaveBlob(e.id, name, indexTestValid, []byte("new")) }
	}
	del := func(name string) func() error { return func() error { return e.st.DeleteBlob(e.id, name) } }
	for i, change := range []func() error{
		update("a"), save("c"), inDoubt(update("a")), update("b"), inDoubt(update("b")), save("d"),
		inDoubt(save("e")), del("c"), inDoubt(update("a")), inDoubt(update("a")), update("a"), save("c"), del("d"),
	} {
		before := e.index(t)
		if err := change(); err != nil {
			t.Fatalf("change %d: %v", i, err)
		}
		after := e.index(t)
		if bytes.Equal(before, after) {
			continue // undone
		}
		cut := append(bytes.Clone(before[:index.IndexFileHeaderSize]), after[index.IndexFileHeaderSize:]...)
		dir := copyWithIndex(t, e, cut)
		st, err := NewDirStorage(dir, time.Now, testKey())
		if err != nil {
			t.Fatalf("change %d, cut: %v", i, err)
		}
		st.Close()
		got, err := os.ReadFile(filepath.Join(dir, indexName))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got[index.IndexFileHeaderSize:], before[index.IndexFileHeaderSize:]) && !bytes.Equal(got[index.IndexFileHeaderSize:], after[index.IndexFileHeaderSize:]) {
			t.Fatalf("change %d: the repaired index is neither of the two", i)
		}
	}
}

// Records that expire together are revoked with one write of the index, all or none, whether
// that is a new file or a write in place.
func TestDeleteExpiredWritesOnce(t *testing.T) {
	for _, inPlace := range []bool{false, true} {
		e := newIndexEnv(t)
		var want []string
		for i := range 5 {
			name := fmt.Sprint("n", i)
			if err := errors.Join(
				e.st.SaveCertificate(e.id, name, MustNewSerialNumber(uint64(i+1)), indexTestValid, []byte("cert")),
				e.st.SaveKeyPair(e.id, name, MustNewSerialNumber(uint64(i+10)), indexTestValid, []byte("k"), []byte("c")),
				e.st.SavePrivateKey(e.id, name, indexTestValid, []byte("key")),
			); err != nil {
				t.Fatal(err)
			}
			want = append(want, name)
		}
		later := ValidityInfo{NotBefore: indexTestValid.NotBefore, NotAfter: indexTestValid.NotAfter.Add(24 * time.Hour)}
		if err := e.st.SaveCertificate(e.id, "later", MustNewSerialNumber(100), later, []byte("cert")); err != nil {
			t.Fatal(err)
		}
		at := indexTestValid.NotAfter.Add(time.Minute)
		counter, files := e.st.GetRecordCounter(), len(names(t, e.dir))

		restore := failIndexWrites(t, errors.New("I/O error"))
		if err := e.st.DeleteExpired(at); err == nil {
			t.Fatal("succeeded")
		}
		if n := e.st.GetCertificateCount(e.id); n != len(want)+1 || len(names(t, e.dir)) != files {
			t.Fatalf("a failed cleanup left %d certificates and %v", n, names(t, e.dir))
		}
		restore()
		if inPlace {
			restore = failIndexWrites(t, syscall.ENOSPC)
		}
		if err := e.st.DeleteExpired(at); err != nil {
			t.Fatal(err)
		}
		restore()
		if got := e.st.GetRecordCounter(); got != counter+1 {
			t.Fatalf("%d writes", got-counter)
		}
		e.wantHeader(t)
		for _, st := range []*dirStorage{e.st, openContentTest(t, e.dir)} {
			if c, k, p := st.GetCertificateCount(e.id), st.GetKeyPairCount(e.id), st.GetPrivateKeyCount(e.id); c != 1 || k != 0 || p != 0 {
				t.Fatalf("left %d certificates, %d key pairs, %d keys", c, k, p)
			}
			if _, err := st.LoadCertificate(e.id, "later"); err != nil {
				t.Fatal(err)
			}
		}
		if got := len(names(t, e.dir)); got != files-3*len(want) {
			t.Fatalf("files left: %v", names(t, e.dir))
		}
	}
}

// A save is left in doubt and then the disk is full. The index before it is put back in place.
func TestSaveInDoubtUndoneOnFullDisk(t *testing.T) {
	e := newIndexEnv(t)
	before := e.index(t)
	prev, syncs := syncStorageDir, 0
	t.Cleanup(func() { syncStorageDir = prev })
	syncStorageDir = func(d *os.Root) error {
		if syncs++; syncs == 2 { // the first is the content's
			failIndexWrites(t, syscall.ENOSPC)
			return errors.New("I/O error")
		}
		return prev(d)
	}
	if err := e.st.SaveBlob(e.id, "c", indexTestValid, []byte("x")); err == nil || errors.Is(err, errIndexInDoubt) {
		t.Fatalf("save: %v", err)
	}
	if !bytes.Equal(e.index(t), before) {
		t.Fatal("the index was not put back")
	}
	wantBlob(t, openContentTest(t, e.dir), e.id, "b", "first")
}

// While the disk may still have the file of the reserve as index.dat, nothing is written into it.
func TestReserveIsNotWrittenWhileInDoubt(t *testing.T) {
	for name, syncErr := range map[string]error{"I/O error": errors.New("I/O error"), "cannot sync": syscall.EINVAL} {
		t.Run(name, func(t *testing.T) {
			e := newIndexEnv(t)
			onDisk, err := os.Open(filepath.Join(e.dir, indexName))
			if err != nil {
				t.Fatal(err)
			}
			defer onDisk.Close()
			want := e.index(t)
			prev := syncStorageDir
			t.Cleanup(func() { syncStorageDir = prev })
			broken := false
			syncStorageDir = func(d *os.Root) error {
				if broken = broken || !bytes.Equal(e.index(t), want); broken {
					return syncErr
				}
				return prev(d)
			}
			for i := range 3 {
				if err := e.st.UpdateBlob(e.id, "b", indexTestValid, []byte{byte(i)}); (err == nil) != (syncErr == syscall.EINVAL) {
					t.Fatal(err)
				}
				e.st.DeleteExpired(time.Now())
				got, err := readIndex(onDisk)
				if err != nil || !bytes.Equal(got, want) {
					t.Fatalf("the index on the disk was written to: %v", err)
				}
			}
		})
	}
}

// A record is rewritten in place while the disk may still have another file as index.dat. That
// is not done until the names are on the disk, and the cleanup sees to it.
func TestWriteInPlaceSyncsNames(t *testing.T) {
	e := newIndexEnv(t)
	prev, syncs, failing := syncStorageDir, 0, true
	t.Cleanup(func() { syncStorageDir = prev })
	syncStorageDir = func(d *os.Root) error {
		if syncs++; syncs > 1 && failing { // the first is the content's
			return errors.New("I/O error")
		}
		return prev(d)
	}
	if err := e.st.UpdateBlob(e.id, "b", indexTestValid, []byte("second")); !errors.Is(err, errIndexInDoubt) {
		t.Fatalf("update: %v", err)
	}
	restore := failIndexWrites(t, syscall.ENOSPC)
	if err := e.st.DeleteBlob(e.id, "a"); !errors.Is(err, errIndexInDoubt) {
		t.Fatalf("delete: %v", err)
	}
	if err := e.st.DeleteExpired(time.Now()); err == nil {
		t.Fatal("the cleanup says that the index is on the disk")
	}
	failing = false
	if err := e.st.DeleteExpired(time.Now()); err != nil {
		t.Fatal(err)
	}
	restore()
	if err := e.st.DeleteExpired(time.Now()); err != nil { // there is space again
		t.Fatal(err)
	}
	if info, err := os.Stat(filepath.Join(e.dir, indexTempName)); err != nil || info.Size() != int64(len(e.index(t))) {
		t.Fatalf("no reserve: %v, %v", info, err)
	}
	if _, err := openContentTest(t, e.dir).LoadBlob(e.id, "a"); !errors.Is(err, ErrNotExist) {
		t.Fatalf("the deleted record: %v", err)
	}
}

// The cleanup syncs the names that a change could not, and takes the reserve that waits for it.
func TestCleanupSyncsNames(t *testing.T) {
	e := newIndexEnv(t)
	prev, syncs, failing := syncStorageDir, 0, true
	t.Cleanup(func() { syncStorageDir = prev })
	syncStorageDir = func(d *os.Root) error {
		if syncs++; syncs > 1 && failing { // the first is the content's
			return errors.New("I/O error")
		}
		return prev(d)
	}
	if err := e.st.UpdateBlob(e.id, "b", indexTestValid, []byte("second")); !errors.Is(err, errIndexInDoubt) {
		t.Fatalf("update: %v", err)
	}
	if err := e.st.DeleteExpired(time.Now()); err == nil {
		t.Fatal("the cleanup says that the index is on the disk")
	}
	failing = false
	if err := e.st.DeleteExpired(time.Now()); err != nil {
		t.Fatal(err)
	}
	fillDisk(t)
	inPlace, prevAt := 0, writeIndexAt
	t.Cleanup(func() { writeIndexAt = prevAt })
	writeIndexAt = func(f *os.File, b []byte, off int64) (int, error) { inPlace++; return prevAt(f, b, off) }
	if err := e.st.DeleteBlob(e.id, "a"); err != nil || inPlace != 0 {
		t.Fatalf("delete: %v, %d writes in place", err, inPlace)
	}
}

// On a file system that cannot exchange two names, a new file is the reserve.
func TestReserveWithoutExchange(t *testing.T) {
	prev := exchangeNames
	t.Cleanup(func() { exchangeNames = prev })
	exchangeNames = func(*os.Root, string, string) error { return syscall.EINVAL }
	TestStopDuringDeleteOnFullDisk(t)
}

// The reserve has the size of the index after each change, a restart included, and a failed
// change does not take it away.
func TestReserveSize(t *testing.T) {
	e := newIndexEnv(t)
	check := func(when string) {
		t.Helper()
		info, err := os.Stat(filepath.Join(e.dir, indexTempName))
		if err != nil || info.Size() != int64(len(e.index(t))) {
			t.Fatalf("%s: %v, %v; want %d bytes", when, info, err, len(e.index(t)))
		}
	}
	check("saved")
	restore := fillDisk(t)
	if err := e.st.SaveBlob(e.id, "c", indexTestValid, []byte("x")); !errors.Is(err, syscall.ENOSPC) {
		t.Fatal(err)
	}
	check("a save failed")
	if err := e.st.DeleteBlob(e.id, "a"); err != nil {
		t.Fatal(err)
	}
	check("deleted on a full disk")
	restore()
	if err := os.Remove(filepath.Join(e.dir, indexTempName)); err != nil {
		t.Fatal(err)
	}
	e.st = openContentTest(t, e.dir)
	if err := e.st.DeleteExpired(time.Now()); err != nil {
		t.Fatal(err)
	}
	check("first cleanup")
}

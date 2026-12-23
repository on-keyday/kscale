package storage

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func openContentTest(t *testing.T, dir string) *dirStorage {
	t.Helper()
	st, err := NewDirStorage(dir, time.Now, testKey())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st.(*dirStorage)
}

func wantBlob(t *testing.T, st *dirStorage, id ManagerID, name, want string) {
	t.Helper()
	got, err := st.LoadBlob(id, name)
	if err != nil || string(got) != want {
		t.Fatalf("blob %s = %q, %v; want %q", name, got, err, want)
	}
	if n, err := VerifyRecordsValidAt(st, time.Now()); err != nil {
		t.Fatalf("%d records do not verify, as a restore checks them: %v", n, err)
	}
}

// When the content of an update is cut, or the index is not written after it, the previous
// content stays readable, by the running storage and by the next one that opens the directory.
func TestInterruptedUpdateKeepsPreviousContent(t *testing.T) {
	valid := ValidityInfo{NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	for name, interrupt := range map[string]func(t *testing.T, st *dirStorage){
		"content cut": func(t *testing.T, _ *dirStorage) {
			prev := writeTemp
			t.Cleanup(func() { writeTemp = prev })
			writeTemp = func(f *os.File, data []byte) error {
				f.Write(data[:len(data)/2])
				return errors.New("write cut")
			}
		},
		"index not written": func(t *testing.T, st *dirStorage) { st.certIndex.Close() },
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			st := openContentTest(t, dir)
			id, err := MakeRandomManagerID()
			if err != nil {
				t.Fatal(err)
			}
			if err := st.SaveBlob(id, "b", valid, []byte("first")); err != nil {
				t.Fatal(err)
			}
			prev := writeTemp
			interrupt(t, st)
			if err := st.UpdateBlob(id, "b", valid, []byte("second")); err == nil {
				t.Fatal("the interrupted update succeeded")
			}
			wantBlob(t, st, id, "b", "first")
			writeTemp = prev

			st = openContentTest(t, dir)
			wantBlob(t, st, id, "b", "first")
			if err := st.UpdateBlob(id, "b", valid, []byte("third")); err != nil {
				t.Fatal(err)
			}
			wantBlob(t, st, id, "b", "third")
			wantBlob(t, openContentTest(t, dir), id, "b", "third")
		})
	}
}

// A new record enters the index only once its content is complete.
func TestInterruptedSaveLeavesNoRecord(t *testing.T) {
	dir := t.TempDir()
	valid := ValidityInfo{NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	st := openContentTest(t, dir)
	id, err := MakeRandomManagerID()
	if err != nil {
		t.Fatal(err)
	}
	prev := writeTemp
	defer func() { writeTemp = prev }()
	writeTemp = func(*os.File, []byte) error { return errors.New("write cut") }
	if err := st.SaveBlob(id, "b", valid, []byte("lost")); err == nil {
		t.Fatal("the interrupted save succeeded")
	}
	writeTemp = prev

	// A stop, unlike an error, also leaves the partial file.
	st = openContentTest(t, dir)
	if n := st.GetBlobCount(id); n != 0 {
		t.Fatalf("%d records after an interrupted save", n)
	}
	if err := os.WriteFile(filepath.Join(dir, fileName(st.fileCounter)), []byte("partial, and longer than what is saved over it: 0123456789012345678901234567890123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveBlob(id, "b", valid, []byte("saved")); err != nil {
		t.Fatalf("save over an interrupted save's file: %v", err)
	}
	wantBlob(t, openContentTest(t, dir), id, "b", "saved")
}

// An update leaves one file per record, however often it runs.
func TestUpdateRemovesPreviousFile(t *testing.T) {
	dir := t.TempDir()
	valid := ValidityInfo{NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	st := openContentTest(t, dir)
	id, err := MakeRandomManagerID()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveBlob(id, "b", valid, []byte("0")); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := st.UpdateBlob(id, "b", valid, []byte("1")); err != nil {
			t.Fatal(err)
		}
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 2 {
		t.Fatalf("%d files (%v), want index.dat and one content", len(entries), err)
	}
}

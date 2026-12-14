package storage

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testKey() []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = byte(i + 1)
	}
	return k
}

// A write cut part way (a crash, a full disk) must leave the previous version readable. The
// file used to be rewritten in place, and a cut write left a blob that no longer decrypted.
func TestSaveToFileCutWriteKeepsPreviousVersion(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ca_state.dat")
	if err := SaveAESEncryptedDataToFile(path, []byte("version 1"), testKey()); err != nil {
		t.Fatal(err)
	}

	cut := errors.New("write cut")
	orig := writeTemp
	writeTemp = func(f *os.File, data []byte) error {
		if _, err := f.Write(data[:len(data)/2]); err != nil {
			return err
		}
		return cut
	}
	err := SaveAESEncryptedDataToFile(path, []byte("version 2, longer than the first"), testKey())
	writeTemp = orig
	if !errors.Is(err, cut) {
		t.Fatalf("save: got %v, want the cut", err)
	}
	got, err := LoadAESEncryptedDataFromFile(path, testKey())
	if err != nil {
		t.Fatalf("load after a cut write: %v", err)
	}
	if string(got) != "version 1" {
		t.Fatalf("load after a cut write: got %q, want the previous version", got)
	}

	// A crash also leaves the partial temporary file behind; it is not read, and the next
	// save still replaces the file.
	if err := os.WriteFile(filepath.Join(dir, ".ca_state.dat.tmp-crashed"), []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SaveAESEncryptedDataToFile(path, []byte("version 3"), testKey()); err != nil {
		t.Fatal(err)
	}
	got, err = LoadAESEncryptedDataFromFile(path, testKey())
	if err != nil || string(got) != "version 3" {
		t.Fatalf("load: %q, %v", got, err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("mode %v, want 0600", perm)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if n := e.Name(); strings.HasPrefix(n, ".ca_state.dat.tmp-") && n != ".ca_state.dat.tmp-crashed" {
			t.Fatalf("a successful or failed save left %s behind", n)
		}
	}
}

// HighestSerial covers revoked and expired records and survives a reopen, per manager.
func TestHighestSerial(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	st, err := NewDirStorage(dir, time.Now, testKey())
	if err != nil {
		t.Fatal(err)
	}
	mgr, _ := MakeRandomManagerID()
	other, _ := MakeRandomManagerID()
	expiring, _ := MakeRandomManagerID()
	if _, ok := st.HighestSerial(mgr); ok {
		t.Fatal("empty storage reports a serial")
	}
	valid := ValidityInfo{NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour)}
	shortLived := ValidityInfo{NotBefore: now.Add(-time.Minute), NotAfter: now.Add(2 * time.Second)}
	for _, c := range []struct {
		mgr    ManagerID
		name   string
		serial uint64
		v      ValidityInfo
	}{
		{mgr, "a", 3, valid},
		{mgr, "b", 10, valid}, // revoked below: holds the highest serial of mgr
		{other, "x", 100, valid},
		{expiring, "c", 9, valid},
		{expiring, "d", 20, shortLived}, // expired at the reopen: the highest of expiring
	} {
		if err := st.SaveCertificate(c.mgr, c.name, MustNewSerialNumber(c.serial), c.v, []byte(c.name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.DeleteCertificate(mgr, "b"); err != nil { // revoked
		t.Fatal(err)
	}
	if err := st.UpdateCertificate(mgr, "a", MustNewSerialNumber(8), valid, []byte("a2")); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateCertificate(expiring, "c", MustNewSerialNumber(11), valid, []byte("c2")); err != nil {
		t.Fatal(err)
	}
	want := func(st CertificateStorage, m ManagerID, n uint64) {
		t.Helper()
		got, ok := st.HighestSerial(m)
		if exp := MustNewSerialNumber(n); !ok || !bytes.Equal(got.Serial[:], exp.Serial[:]) {
			t.Fatalf("HighestSerial: got %x (%v), want %d", got.Serial, ok, n)
		}
	}
	want(st, mgr, 10)
	want(st, other, 100)
	want(st, expiring, 20)
	st.Close()

	// Reopened after "d" expired: the loader drops it and "b" is revoked, but their serials
	// still count.
	st2, err := NewDirStorage(dir, func() time.Time { return now.Add(time.Hour / 2) }, testKey())
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	if _, err := st2.GetCertificateRawIndex(expiring, "d"); err == nil {
		t.Fatal("expired record still loaded")
	}
	if _, err := st2.GetCertificateRawIndex(mgr, "b"); err == nil {
		t.Fatal("revoked record still loaded")
	}
	want(st2, mgr, 10)
	want(st2, other, 100)
	want(st2, expiring, 20)
}

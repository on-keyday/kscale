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

	// A crash also leaves the partial temporary file behind; it is not read, the next
	// save still replaces the file, and the next load sweeps it (removeTempRemnants).
	remnant := filepath.Join(dir, ".ca_state.dat.tmp-crashed")
	if err := os.WriteFile(remnant, []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SaveAESEncryptedDataToFile(path, []byte("version 3"), testKey()); err != nil {
		t.Fatal(err)
	}
	got, err = LoadAESEncryptedDataFromFile(path, testKey())
	if err != nil || string(got) != "version 3" {
		t.Fatalf("load: %q, %v", got, err)
	}
	if _, err := os.Stat(remnant); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the load swept no crash leftover: stat %s: %v", remnant, err)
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
		if n := e.Name(); strings.HasPrefix(n, ".ca_state.dat.tmp-") {
			t.Fatalf("a save left %s behind", n)
		}
	}
}

// Once the state file exists, a directory sync that fails after the rename does not fail
// the CA state save. The new content is already in place, and the worst a lost rename can
// cost is the previous version — what a crash just before the rename leaves, and what the
// CA start-up already handles (the storage ends up ahead of the state, the state is caught
// up). Reporting the failure instead made a CA enrollment fail whose certificate record the
// storage had fully written: the node received no certificate, and its retry hit ErrExist
// until an admin revoked the record the storage already held. The save below is the second
// one; the first, which creates the file, is strict (TestSaveCAStateFirstSaveFailsOnDirSyncFailure).
func TestSaveToFileDirSyncFailureStillSucceeds(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ca_state.dat")
	if err := SaveCAStateEncryptedDataToFile(path, []byte("version 1"), testKey()); err != nil {
		t.Fatal(err)
	}

	dirSyncFailed := errors.New("sync directory: input/output error")
	orig := syncDir
	syncDir = func(d *os.File) error { return dirSyncFailed }
	err := SaveCAStateEncryptedDataToFile(path, []byte("version 2, the renamed content"), testKey())
	syncDir = orig
	if err != nil {
		t.Fatalf("save with a failing directory sync: got %v, want success: the rename already put the new file in place", err)
	}
	got, err := LoadAESEncryptedDataFromFile(path, testKey())
	if err != nil || string(got) != "version 2, the renamed content" {
		t.Fatalf("after a directory sync failure: got %q (%v), want the new version", got, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".ca_state.dat.tmp-") {
			t.Fatalf("the save left %s behind", e.Name())
		}
	}
}

// The save that creates the CA state file is strict about its directory fsync, like the
// desired.dat and bootstrap saves. The tolerance of TestSaveToFileDirSyncFailureStillSucceeds
// needs a previous version to fall back to; the first rename has none. Losing it leaves no
// ca_state.dat at all, and cmd/controlplane/main.go then treats the CA's storage as new and
// mints a fresh root over it, making every node enroll again under a key already handed
// out. The caller must hear of the failed save. The rename itself did put the content in
// place, so from the next save on the tolerance is back.
func TestSaveCAStateFirstSaveFailsOnDirSyncFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ca_state.dat")

	dirSyncFailed := errors.New("sync directory: input/output error")
	orig := syncDir
	syncDir = func(d *os.File) error { return dirSyncFailed }
	err := SaveCAStateEncryptedDataToFile(path, []byte("the first CA state"), testKey())
	if err == nil {
		syncDir = orig
		t.Fatal("first save with a failing directory sync: got success, want the strict failure: no state file means the start-up mints a new root over the storage")
	}
	if !errors.Is(err, dirSyncFailed) {
		syncDir = orig
		t.Fatalf("first save: got %v, want the directory sync error", err)
	}
	if !errors.Is(err, ErrDirSyncAfterRename) {
		syncDir = orig
		t.Fatalf("first save: got %v, want it to be the strict after-rename kind a caller of a failed save recognises", err)
	}

	// The file exists now (the rename happened before the sync failed), so under the same
	// failing sync the next save succeeds as the tolerant one it is.
	second := SaveCAStateEncryptedDataToFile(path, []byte("version 2"), testKey())
	syncDir = orig
	if second != nil {
		t.Fatalf("save after the file exists, under a failing directory sync: got %v, want success", second)
	}
	got, err := LoadAESEncryptedDataFromFile(path, testKey())
	if err != nil || string(got) != "version 2" {
		t.Fatalf("after the tolerant save: got %q (%v), want version 2", got, err)
	}
}

// The other saves — the ones desiredstate (desired.dat) and a client's bootstrap info use —
// report a directory sync that fails after the rename as a save failure: their callers
// promise the data is on disk when the save returns, and neither can recover a lost rename
// on its own (see SaveAESEncryptedDataToFile and SavePasswordEncryptedDataToFile). A CA
// state save that creates its file is strict the same way (SaveCAStateEncryptedDataToFile);
// its tolerance needs an older version to fall back to, which a first save does not have.
func TestStrictSavesFailOnDirSyncFailure(t *testing.T) {
	dir := t.TempDir()
	dirSyncFailed := errors.New("sync directory: input/output error")
	orig := syncDir
	syncDir = func(d *os.File) error { return dirSyncFailed }
	aesErr := SaveAESEncryptedDataToFile(filepath.Join(dir, "desired.dat"), []byte("desired state"), testKey())
	pwErr := SavePasswordEncryptedDataToFile(filepath.Join(dir, "client.node.boot"), []byte("boot info"), "pw")
	caErr := SaveCAStateEncryptedDataToFile(filepath.Join(dir, "ca_state.dat"), []byte("CA state"), testKey())
	syncDir = orig

	if !errors.Is(aesErr, dirSyncFailed) {
		t.Fatalf("SaveAESEncryptedDataToFile with a failing directory sync: got %v, want the sync error", aesErr)
	}
	if !errors.Is(pwErr, dirSyncFailed) {
		t.Fatalf("SavePasswordEncryptedDataToFile with a failing directory sync: got %v, want the sync error", pwErr)
	}
	if !errors.Is(caErr, dirSyncFailed) {
		t.Fatalf("first SaveCAStateEncryptedDataToFile with a failing directory sync: got %v, want the sync error: with no previous state file the start-up would mint a new root over the storage", caErr)
	}
	if got, err := LoadAESEncryptedDataFromFile(filepath.Join(dir, "ca_state.dat"), testKey()); err != nil || string(got) != "CA state" {
		t.Fatalf("the CA state save wrote %q (%v): the rename put its content in place even though the save reported the failed sync", got, err)
	}
}

// Load sweeps the ".<name>.tmp-*" files an earlier crash left behind: they hold the same
// encrypted content as the real file and nothing ever reads them. The sweep is scoped to
// the loaded file's own name, so a temporary of a different save survives, as does an
// unrelated file.
func TestLoadSweepsCrashLeftovers(t *testing.T) {
	dir := t.TempDir()
	boot := filepath.Join(dir, "client.node.boot")
	if err := SavePasswordEncryptedDataToFile(boot, []byte("boot data"), "pw"); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(dir, "ca_state.dat")
	if err := SaveAESEncryptedDataToFile(state, []byte("state data"), testKey()); err != nil {
		t.Fatal(err)
	}
	leftovers := []string{
		filepath.Join(dir, ".client.node.boot.tmp-1"),
		filepath.Join(dir, ".client.node.boot.tmp-2"),
	}
	keep := []string{
		filepath.Join(dir, ".ca_state.dat.tmp-7"), // another file's temporary: not this load's to sweep
		filepath.Join(dir, "client.node.boot.bak"),
		filepath.Join(dir, "index.dat"),
	}
	for _, f := range append(leftovers, keep...) {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if data, err := LoadPasswordEncryptedDataFromFile(boot, "pw"); err != nil || string(data) != "boot data" {
		t.Fatalf("load boot: %q (%v)", data, err)
	}
	for _, f := range leftovers {
		if _, err := os.Stat(f); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("the boot load kept the crash leftover %s (stat: %v)", f, err)
		}
	}
	for _, f := range keep {
		if _, err := os.Stat(f); err != nil {
			t.Fatalf("the boot load removed %s: %v", f, err)
		}
	}
	if data, err := LoadAESEncryptedDataFromFile(state, testKey()); err != nil || string(data) != "state data" {
		t.Fatalf("load state: %q (%v)", data, err)
	}
	if _, err := os.Stat(keep[0]); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the state load kept the crash leftover %s", keep[0])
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

// MatchCertificate accepts the bytes a name's record was written for and no others, also
// after an update, a reopen and a migration to another key.
func TestMatchCertificate(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	st, err := NewDirStorage(dir, time.Now, testKey())
	if err != nil {
		t.Fatal(err)
	}
	mgr, _ := MakeRandomManagerID()
	other, _ := MakeRandomManagerID()
	v := ValidityInfo{NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour)}
	for _, name := range []string{"a", "b"} {
		if err := st.SaveCertificate(mgr, name, MustNewSerialNumber(3), v, []byte(name+"1")); err != nil {
			t.Fatal(err)
		}
	}
	want := func(when string, st CertificateStorage, name, data string, match bool) {
		t.Helper()
		got, err := st.MatchCertificate(mgr, name, []byte(data))
		if err != nil || got != match {
			t.Fatalf("%s: %q as the certificate of %q: got %v (%v), want %v", when, data, name, got, err, match)
		}
	}
	want("saved", st, "a", "a1", true)
	want("saved", st, "a", "b1", false) // same serial, another certificate
	want("saved", st, "a", "", false)
	if err := st.UpdateCertificate(mgr, "a", MustNewSerialNumber(3), v, []byte("a2")); err != nil {
		t.Fatal(err)
	}
	want("updated", st, "a", "a2", true)
	want("updated", st, "a", "a1", false)
	st.Close()

	st, err = NewDirStorage(dir, time.Now, testKey())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	want("reopened", st, "a", "a2", true)
	want("reopened", st, "a", "a1", false)

	newKey := testKey()
	newKey[0] ^= 0xff
	moved, err := MigrateDirStorage(st, t.TempDir(), newKey, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer moved.Close()
	want("migrated", moved, "a", "a2", true)
	want("migrated", moved, "a", "a1", false)
	want("migrated", moved, "b", "b1", true)

	if err := st.DeleteCertificate(mgr, "a"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		mgr  ManagerID
		name string
	}{{mgr, "a"}, {mgr, "none"}, {other, "b"}} {
		if ok, err := st.MatchCertificate(c.mgr, c.name, []byte("a2")); ok || !errors.Is(err, ErrNotExist) {
			t.Fatalf("%q without a record: got %v (%v), want ErrNotExist", c.name, ok, err)
		}
	}
}

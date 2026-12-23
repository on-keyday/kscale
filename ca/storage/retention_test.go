package storage_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/on-keyday/kscale/ca/storage"
)

type retentionEnv struct {
	dir    string
	secret []byte
	mgr    storage.ManagerID
}

func newRetentionEnv(t *testing.T) *retentionEnv {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "st")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(i + 7)
	}
	mgr, err := storage.MakeRandomManagerID()
	if err != nil {
		t.Fatal(err)
	}
	return &retentionEnv{dir: dir, secret: secret, mgr: mgr}
}

func (e *retentionEnv) open(t *testing.T, retention time.Duration) storage.CertificateStorage {
	t.Helper()
	st, err := storage.NewDirStorageWithOptions(e.dir, time.Now, append([]byte(nil), e.secret...), storage.DirStorageOptions{ExpiredCertRetention: retention})
	if err != nil {
		t.Fatalf("open storage: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func has(st storage.CertificateStorage, mgr storage.ManagerID, name string) bool {
	_, err := st.GetCertificateRawIndex(mgr, name)
	return err == nil
}

func expiredAgo(ago time.Duration) storage.ValidityInfo {
	now := time.Now()
	return storage.ValidityInfo{NotBefore: now.Add(-ago - time.Hour), NotAfter: now.Add(-ago)}
}

func TestExpiredCertRetention(t *testing.T) {
	e := newRetentionEnv(t)
	st := e.open(t, 2*time.Hour)
	if err := st.SaveCertificate(e.mgr, "c", storage.MustNewSerialNumber(1), expiredAgo(time.Hour), []byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteExpired(time.Now()); err != nil {
		t.Fatal(err)
	}
	if !has(st, e.mgr, "c") {
		t.Fatal("prune removed a record within the retention")
	}
	st.Close()
	if st := e.open(t, 2*time.Hour); !has(st, e.mgr, "c") {
		t.Fatal("reload dropped a record within the retention")
	} else {
		st.Close()
	}
	// The same record with a shorter retention: the loader drops it.
	if st := e.open(t, 30*time.Minute); has(st, e.mgr, "c") {
		t.Fatal("reload kept a record past the retention")
	} else {
		st.Close()
	}
	// ...and with the retention back, a prune past it removes it for good.
	st = e.open(t, 2*time.Hour)
	if err := st.DeleteExpired(time.Now().Add(2 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	if has(st, e.mgr, "c") {
		t.Fatal("prune kept a record past the retention")
	}
}

func TestExpiredCertRetentionOnlyCertificates(t *testing.T) {
	e := newRetentionEnv(t)
	st := e.open(t, 2*time.Hour)
	if err := st.SaveBlob(e.mgr, "b", expiredAgo(time.Hour), []byte("x")); err != nil {
		t.Fatal(err)
	}
	st.Close()
	st = e.open(t, 2*time.Hour)
	if _, err := st.GetBlobRawIndex(e.mgr, "b"); !errors.Is(err, storage.ErrNotExist) {
		t.Fatalf("expired blob loaded under a certificate retention: %v", err)
	}
}

// A record that was garbage when its name was enrolled again must not come back when the
// retention is raised, in particular after the later record has been revoked.
func TestLaterRevokedRecordHidesEarlierOne(t *testing.T) {
	e := newRetentionEnv(t)
	st := e.open(t, 0)
	// R1: expired an hour ago and never pruned (the control plane was down).
	if err := st.SaveCertificate(e.mgr, "n", storage.MustNewSerialNumber(1), expiredAgo(time.Hour), []byte("r1")); err != nil {
		t.Fatal(err)
	}
	st.Close()
	st = e.open(t, 0) // R1 not loaded: the name is free
	if has(st, e.mgr, "n") {
		t.Fatal("expired record loaded with no retention")
	}
	now := time.Now()
	if err := st.SaveCertificate(e.mgr, "n", storage.MustNewSerialNumber(2), storage.ValidityInfo{NotBefore: now, NotAfter: now.Add(time.Hour)}, []byte("r2")); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteCertificate(e.mgr, "n"); err != nil { // revoke R2
		t.Fatal(err)
	}
	st.Close()
	st = e.open(t, 24*time.Hour)
	if has(st, e.mgr, "n") {
		idx, _ := st.GetCertificateRawIndex(e.mgr, "n")
		t.Fatalf("revoked name came back with serial %x after the retention was raised", idx.SerialNumber.Serial)
	}
}

func TestMigrationKeepsRetention(t *testing.T) {
	e := newRetentionEnv(t)
	st := e.open(t, 2*time.Hour)
	if err := st.SaveCertificate(e.mgr, "c", storage.MustNewSerialNumber(1), expiredAgo(time.Hour), []byte("x")); err != nil {
		t.Fatal(err)
	}
	newDir := filepath.Join(t.TempDir(), "migrated")
	if err := os.MkdirAll(newDir, 0o700); err != nil {
		t.Fatal(err)
	}
	migrated, err := storage.MigrateDirStorage(st, newDir, nil, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer migrated.Close()
	if migrated.ExpiredCertRetention() != 2*time.Hour {
		t.Fatalf("retention after migration: %v", migrated.ExpiredCertRetention())
	}
	if !has(migrated, e.mgr, "c") {
		t.Fatal("migration dropped a record within the retention")
	}
}

// An expired record that was never pruned still has its file. Its number must not be handed
// out again after a reload, or the next save overwrites it.
func TestSkippedRecordFileNumberNotReused(t *testing.T) {
	e := newRetentionEnv(t)
	st := e.open(t, 0)
	if err := st.SaveCertificate(e.mgr, "old", storage.MustNewSerialNumber(1), expiredAgo(time.Hour), []byte("x")); err != nil {
		t.Fatal(err)
	}
	st.Close()
	st = e.open(t, 0)
	now := time.Now()
	if err := st.SaveCertificate(e.mgr, "new", storage.MustNewSerialNumber(2), storage.ValidityInfo{NotBefore: now, NotAfter: now.Add(time.Hour)}, []byte("y")); err != nil {
		t.Fatalf("save after reloading past an unpruned expired record: %v", err)
	}
	st.Close()
	st = e.open(t, 2*time.Hour)
	if got, err := st.LoadCertificate(e.mgr, "old"); err != nil || string(got) != "x" {
		t.Fatalf("the expired record's content after the save: %q, %v", got, err)
	}
}

// A record dropped by the loader under a shorter retention is revoked on disk by the next
// prune, so a longer retention later does not bring it back.
func TestLoweredRetentionRevokesForGood(t *testing.T) {
	e := newRetentionEnv(t)
	st := e.open(t, 2*time.Hour)
	if err := st.SaveCertificate(e.mgr, "c", storage.MustNewSerialNumber(1), expiredAgo(time.Hour), []byte("x")); err != nil {
		t.Fatal(err)
	}
	counter := st.GetRecordCounter()
	st.Close()
	st = e.open(t, 30*time.Minute)
	if has(st, e.mgr, "c") {
		t.Fatal("record past the shorter retention loaded")
	}
	if err := st.DeleteExpired(time.Now()); err != nil {
		t.Fatal(err)
	}
	if st.GetRecordCounter() <= counter {
		t.Fatal("prune did not write the revocation")
	}
	st.Close()
	if st := e.open(t, 2*time.Hour); has(st, e.mgr, "c") {
		t.Fatal("record dropped under a shorter retention came back under a longer one")
	}
	if _, err := os.Stat(filepath.Join(e.dir, "file_0")); !os.IsNotExist(err) {
		t.Fatalf("file of the revoked record left behind: %v", err)
	}
}

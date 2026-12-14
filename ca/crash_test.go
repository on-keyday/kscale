package ca

import (
	"crypto/ed25519"
	"crypto/x509"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/ca/storage"
	"github.com/on-keyday/kscale/ca/storage/index"
)

// reopen loads the CA from what is on disk, as a control plane restart does, and returns
// the error instead of failing.
func (e *graceEnv) reopen(t *testing.T) (*CA, error) {
	t.Helper()
	state, err := storage.LoadAESEncryptedDataFromFile(e.statePath, clone(e.secret))
	if err != nil {
		t.Fatalf("load CA state file: %v", err)
	}
	e.certStorage.Close()
	st, err := storage.NewDirStorageWithOptions(e.storageDir, time.Now, clone(e.secret), storage.DirStorageOptions{ExpiredCertRetention: e.retention})
	if err != nil {
		t.Fatalf("reopen storage: %v", err)
	}
	e.certStorage = st
	t.Cleanup(func() { st.Close() })
	return NewFromCAState(state, st, e.statePath, clone(e.secret))
}

func freshPub(t *testing.T) ed25519.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

// The control plane stops after the storage took a certificate and before the CA state was
// saved (here: the state file is put back to the version before). It used to refuse to start
// for good. Now it starts, the next serial is above the lost ones, and a name revoked and
// enrolled again does not get its old serial back, which would let the revoked certificate
// pass checkSerial again.
func TestRestartAfterStateSaveLost(t *testing.T) {
	e := newGraceEnv(t)
	before, err := os.ReadFile(e.statePath)
	if err != nil {
		t.Fatal(err)
	}

	issued, err := e.ca.IssueCertificate("node.grace.test", freshPub(t), "app", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	renewed, _, err := e.ca.UpdateCertificate("node.grace.test", freshPub(t), "app", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	lost := []*x509.Certificate{parse(t, issued), parse(t, renewed)}
	if err := os.WriteFile(e.statePath, before, 0o600); err != nil { // the saves never happened
		t.Fatal(err)
	}

	c, err := e.reopen(t)
	if err != nil {
		t.Fatalf("restart with the storage ahead of the state: %v", err)
	}
	// The caught-up state is saved: the next restart sees the counters equal.
	saved, err := storage.LoadAESEncryptedDataFromFile(e.statePath, clone(e.secret))
	if err != nil {
		t.Fatal(err)
	}
	var s index.CAState
	if err := s.DecodeExact(saved); err != nil {
		t.Fatal(err)
	}
	if s.RecordCounter != e.certStorage.GetRecordCounter() {
		t.Fatalf("state not caught up: record counter %d, storage %d", s.RecordCounter, e.certStorage.GetRecordCounter())
	}
	for _, old := range lost {
		if c.serialNum.Cmp(old.SerialNumber) <= 0 {
			t.Fatalf("next serial %v is not above the lost serial %v", c.serialNum, old.SerialNumber)
		}
	}

	if err := c.RevokeCertificate("node.grace.test"); err != nil {
		t.Fatal(err)
	}
	again, err := c.IssueCertificate("node.grace.test", freshPub(t), "app", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	fresh := parse(t, again)
	for _, old := range lost {
		if fresh.SerialNumber.Cmp(old.SerialNumber) == 0 {
			t.Fatalf("re-enrolled name got serial %v again", old.SerialNumber)
		}
		if err := c.checkSerial(old); err == nil {
			t.Fatalf("certificate with serial %v, revoked, passes checkSerial", old.SerialNumber)
		}
	}
	if err := c.checkSerial(fresh); err != nil {
		t.Fatalf("re-enrolled certificate: %v", err)
	}
	if _, err := e.reopen(t); err != nil {
		t.Fatalf("restart after recovery: %v", err)
	}
}

// The opposite: the storage is put back to an older copy while the state is newer. That is
// what a rollback of the index looks like (it would bring back a revoked certificate), so it
// is still refused, and the error says what happened and how to recover.
func TestRestartRefusesStorageBehindState(t *testing.T) {
	e := newGraceEnv(t)
	if _, err := e.ca.IssueCertificate("node.grace.test", freshPub(t), "app", time.Hour); err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(t.TempDir(), "storage")
	copyDir(t, e.storageDir, backup)
	if err := e.ca.RevokeCertificate("node.grace.test"); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(e.storageDir); err != nil {
		t.Fatal(err)
	}
	copyDir(t, backup, e.storageDir)

	_, err := e.reopen(t)
	if err == nil {
		t.Fatal("restart with the storage behind the state succeeded")
	}
	for _, want := range []string{"older than the CA state", "same backup"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q does not say %q", err, want)
		}
	}
}

func copyDir(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		to := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(to, 0o700)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(to, b, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
}

// Replacing an existing key pair (a Let's Encrypt renewal) returned an error after the update
// had succeeded, and skipped the state save after the write.
func TestSaveOrUpdateKeyPairReplacesAndSavesState(t *testing.T) {
	e := newGraceEnv(t)
	mgr, err := storage.MakeRandomManagerID()
	if err != nil {
		t.Fatal(err)
	}
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	v := storage.ValidityInfo{NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour)}
	for i, der := range [][]byte{[]byte("first"), []byte("second")} {
		if err := e.ca.SaveOrUpdateKeyPair(mgr, storage.MustNewSerialNumber(uint64(100+i)), "example.test", v, priv, der); err != nil {
			t.Fatalf("save %d: %v", i, err)
		}
	}
	c := e.restart(t) // fails when the storage was written without a state save after it
	_, der, err := c.LoadKeyPair(mgr, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	if string(der) != "second" {
		t.Fatalf("key pair not replaced: %q", der)
	}
}

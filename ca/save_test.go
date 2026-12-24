package ca

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/on-keyday/kscale/ca/storage"
)

func saveEncrypted(t *testing.T, path, password string, boot *BootstrapInfo) {
	t.Helper()
	dumped, err := boot.DumpResult()
	if err != nil {
		t.Fatal(err)
	}
	if err := storage.SavePasswordEncryptedDataToFile(path, dumped, password); err != nil {
		t.Fatal(err)
	}
}

// An expired saved certificate is renewed with itself, without a token, within the CA's
// expired-renew window; the renewed one is saved.
func TestLoadOrBootstrapAndSaveRenewsExpired(t *testing.T) {
	e := newExpiredEnv(t, 24*time.Hour, 24*time.Hour)
	const cn, pw = "save1.grace.test", "pw"
	path := filepath.Join(t.TempDir(), "boot.enc")
	old := e.enrollExpired(t, cn, 3*time.Hour)
	saveEncrypted(t, path, pw, old)

	got, tried, err := LoadOrBootstrapAndSave(context.Background(), e.sess, mustCID(), path, pw, nil, cn, "app", CAPinPolicy{})
	if err != nil || tried {
		t.Fatalf("expired saved certificate: tried bootstrap=%v err=%v", tried, err)
	}
	if bytes.Equal(got.SelfCert, old.SelfCert) {
		t.Fatal("returned the expired certificate")
	}
	if err := e.handshake(got); err != nil {
		t.Fatalf("handshake with the renewed certificate: %v", err)
	}
	data, err := storage.LoadPasswordEncryptedDataFromFile(path, pw)
	if err != nil {
		t.Fatal(err)
	}
	saved, err := LoadCertInfo(data)
	if err != nil || !bytes.Equal(saved.SelfCert, got.SelfCert) {
		t.Fatalf("renewed certificate not saved (err=%v)", err)
	}
}

// With the window off the renewal is refused and the token decides, as before: none is an
// error, one enrolls afresh.
func TestLoadOrBootstrapAndSaveExpiredWindowOff(t *testing.T) {
	e := newExpiredEnv(t, 24*time.Hour, 0)
	const cn, pw = "save2.grace.test", "pw"
	path := filepath.Join(t.TempDir(), "boot.enc")
	old := e.enrollExpired(t, cn, 3*time.Hour)
	saveEncrypted(t, path, pw, old)

	if _, _, err := LoadOrBootstrapAndSave(context.Background(), e.sess, mustCID(), path, pw, nil, cn, "app", CAPinPolicy{}); err == nil {
		t.Fatal("expired certificate accepted with the window off and no token")
	}
	token, err := e.ca.GenerateBootstrapToken(time.Minute, "app", ".grace.test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	got, tried, err := LoadOrBootstrapAndSave(context.Background(), e.sess, mustCID(), path, pw, token, cn, "app", CAPinPolicy{})
	if err != nil || !tried {
		t.Fatalf("token after a refused renewal: tried=%v err=%v", tried, err)
	}
	if err := e.handshake(got); err != nil {
		t.Fatalf("handshake with the re-enrolled certificate: %v", err)
	}
}

// The bootstrap save is strict: when its directory fsync fails after the rename, the call
// reports it instead of returning success. Its first save creates the file, and the
// enrollment has already spent the token — if that rename were lost without a word, the
// file would simply be gone and the client could not enroll again, while believing its
// bootstrap was durable. The enrollment itself did succeed, so with the disk usable again
// the saved file is there and no new token is needed.
func TestBootstrapSaveReportsDirSyncFailure(t *testing.T) {
	e := newGraceEnv(t)
	const cn, pw = "save3.grace.test", "pw"
	path := filepath.Join(t.TempDir(), "boot.enc")
	token, err := e.ca.GenerateBootstrapToken(time.Minute, "app", ".grace.test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	prev := storage.SetSyncDirForTest(func(d *os.File) error { return errors.New("sync directory: input/output error") })
	_, tried, err := LoadOrBootstrapAndSave(context.Background(), e.sess, mustCID(), path, pw, token, cn, "app", CAPinPolicy{})
	storage.SetSyncDirForTest(prev)
	if !tried || err == nil {
		t.Fatalf("bootstrap whose save could not sync the directory: tried=%v err=%v, want the save failure reported", tried, err)
	}
	if !errors.Is(err, storage.ErrDirSyncAfterRename) {
		t.Fatalf("the reported error is not the failed directory sync: %v", err)
	}
	got, tried, err := LoadOrBootstrapAndSave(context.Background(), e.sess, mustCID(), path, pw, nil, cn, "app", CAPinPolicy{})
	if err != nil || tried {
		t.Fatalf("load after the reported save failure: tried=%v err=%v", tried, err)
	}
	if err := e.handshake(got); err != nil {
		t.Fatalf("handshake with the loaded certificate: %v", err)
	}
}

// A link that leads nowhere is not "no file yet": the token is not used and the link stays.
func TestLoadOrBootstrapAndSaveRefusesADanglingLink(t *testing.T) {
	e := newGraceEnv(t)
	path := filepath.Join(t.TempDir(), "boot.enc")
	if err := os.Symlink("not-mounted/boot.enc", path); err != nil {
		t.Fatal(err)
	}
	token, err := e.ca.GenerateBootstrapToken(time.Minute, "app", ".grace.test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, tried, err := LoadOrBootstrapAndSave(context.Background(), e.sess, mustCID(), path, "pw", token, "save4.grace.test", "app", CAPinPolicy{}); tried || err == nil {
		t.Fatalf("tried=%v err=%v, want an error before the token is used", tried, err)
	}
	if to, err := os.Readlink(path); err != nil || to != "not-mounted/boot.enc" {
		t.Errorf("the link is now %q, %v", to, err)
	}
}

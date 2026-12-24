package client

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/on-keyday/kscale/ca"
)

func (e *expiredCA) wantToken(t *testing.T, token []byte, state ca.BootstrapTokenState, certificates int) {
	t.Helper()
	i, ok := e.ca.BootstrapToken(ca.BootstrapTokenID(token))
	if !ok || i.State != state || i.Certificates != certificates {
		t.Fatalf("token = %+v (known %v), want state %q with %d certificates", i, ok, state, certificates)
	}
}

// A certificate that could not be saved is not handed to the caller, whose handshake would
// spend the token. The same token then enrolls again.
func TestEnrollFailsWhenCertificateIsNotSaved(t *testing.T) {
	e := newExpiredCA(t, 0)
	path := filepath.Join(t.TempDir(), "client.app.boot")
	const cn = "save1.expired.test"
	token := e.token(t, time.Hour)
	enroll := func() (*ca.BootstrapInfo, error) {
		return Enroll(context.Background(), e.sess, testCID(t), cn, token, "app", path, ca.CAPinPolicy{})
	}
	// A directory in the way of the probe: nothing is asked of the control plane.
	if err := os.Mkdir(path+".probe", 0o700); err != nil {
		t.Fatal(err)
	}
	if boot, err := enroll(); err == nil || boot != nil {
		t.Fatalf("enrolled without being able to save: %v", err)
	}
	e.wantToken(t, token, ca.BootstrapTokenUnused, 0)

	// The probe passes and only the certificate's own file cannot be written.
	if err := os.RemoveAll(path + ".probe"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if boot, err := enroll(); err == nil || boot != nil {
		t.Fatalf("returned a certificate that was not saved: %v", err)
	}
	e.wantToken(t, token, ca.BootstrapTokenUnconfirmed, 1)

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	boot, err := enroll()
	if err != nil {
		t.Fatalf("enroll again with the same token: %v", err)
	}
	if !bytes.Equal(savedCert(t, path), boot.SelfCert) {
		t.Fatal("the certificate returned is not the saved one")
	}
	if err := e.handshake(t, boot); err != nil {
		t.Fatal(err)
	}
	e.wantToken(t, token, ca.BootstrapTokenUsed, 2)
}

// Two processes enroll from one data dir at once. The second waits, and returns what the
// first saved instead of replacing it.
func TestEnrollWaitsForAnotherProcess(t *testing.T) {
	e := newExpiredCA(t, 0)
	path := filepath.Join(t.TempDir(), "client.app.boot")
	const cn = "save2.expired.test"
	token := e.token(t, time.Hour)
	ctx := context.Background()

	unlock, err := lockRenewalFile(ctx, path+".lock") // the first process
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		boot *ca.BootstrapInfo
		err  error
	}
	done := make(chan result, 1)
	cid := testCID(t)
	go func() {
		boot, err := Enroll(ctx, e.sess, cid, cn, token, "app", path, ca.CAPinPolicy{})
		done <- result{boot, err}
	}()
	select {
	case r := <-done:
		t.Fatalf("enrolled while another process was enrolling: %v", r.err)
	case <-time.After(500 * time.Millisecond):
	}
	e.wantToken(t, token, ca.BootstrapTokenUnused, 0)
	first, err := ca.BootstrapProtocol(ctx, testCID(t), e.sess, "ed25519", cn, token, "app", ca.CAPinPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	dumped, err := first.DumpResult()
	if err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(path, dumped, 0o600); err != nil {
		t.Fatal(err)
	}
	unlock()

	r := <-done
	if r.err != nil {
		t.Fatal(r.err)
	}
	if !bytes.Equal(r.boot.SelfCert, first.SelfCert) || !bytes.Equal(savedCert(t, path), first.SelfCert) {
		t.Fatal("the second process replaced the first one's certificate")
	}
	if err := e.handshake(t, first); err != nil {
		t.Fatal(err)
	}
	e.wantToken(t, token, ca.BootstrapTokenUsed, 1)
}

// Another process saves its certificate just after this one found none, at each of the two
// places that look. The saved one is used, and nothing more is asked of the control plane.
func TestEnrollUsesACertificateSavedMeanwhile(t *testing.T) {
	e := newExpiredCA(t, 0)
	ctx := context.Background()
	defer func() { readFile, statFile = os.ReadFile, os.Stat }()
	for i, at := range []string{"stat", "read"} {
		dir := t.TempDir()
		path := ClientCertPath(dir, "app")
		cn := []string{"meanwhile1.expired.test", "meanwhile2.expired.test"}[i]
		token := e.token(t, time.Hour)
		if err := os.WriteFile(BootstrapTokenPath(dir, "app"), token, 0o600); err != nil {
			t.Fatal(err)
		}
		first, err := ca.BootstrapProtocol(ctx, testCID(t), e.sess, "ed25519", cn, token, "app", ca.CAPinPolicy{})
		if err != nil {
			t.Fatal(err)
		}
		dumped, err := first.DumpResult()
		if err != nil {
			t.Fatal(err)
		}
		saved := false
		save := func(looked, p string) {
			if looked != at || p != path || saved {
				return
			}
			saved = true
			if err := writeFileAtomic(path, dumped, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		statFile = func(p string) (os.FileInfo, error) {
			fi, err := os.Stat(p)
			save("stat", p)
			return fi, err
		}
		readFile = func(p string) ([]byte, error) {
			b, err := os.ReadFile(p)
			save("read", p)
			return b, err
		}
		boot, err := EnrollFromDataDir(ctx, e.sess, testCID(t), dir, "app", cn, false, nil)
		if err != nil {
			t.Fatalf("saved after the %s: %v", at, err)
		}
		if !saved || !bytes.Equal(boot.SelfCert, first.SelfCert) {
			t.Errorf("saved after the %s (%v): not the certificate the other process saved", at, saved)
		}
		e.wantToken(t, token, ca.BootstrapTokenUnconfirmed, 1)
	}
}

// A disk with room for the certificate and not for much more: the renewal goes through. With
// less room none is requested. The limit on the size of a file stands in for the full disk;
// the CA of this test writes under it too, and its files are smaller.
func TestRenewOnANearlyFullDisk(t *testing.T) {
	// The limit is the process's, and go test writes a log of its own from this one.
	const child = "KSCALE_TEST_FILE_SIZE_LIMIT"
	if os.Getenv(child) == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestRenewOnANearlyFullDisk$", "-test.v")
		cmd.Env = append(os.Environ(), child+"=1")
		if out, err := cmd.CombinedOutput(); err != nil || !bytes.Contains(out, []byte("--- PASS: TestRenewOnANearlyFullDisk")) {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	e := newExpiredCA(t, 0)
	path := filepath.Join(t.TempDir(), "client.app.boot")
	const cn = "full.expired.test"
	ctx := context.Background()
	boot, err := Enroll(ctx, e.sess, testCID(t), cn, e.token(t, time.Hour), "app", path, ca.CAPinPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	signal.Ignore(syscall.SIGXFSZ)
	defer signal.Reset(syscall.SIGXFSZ)
	var old syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
		t.Fatal(err)
	}
	renew := func(room int64) (*ca.BootstrapInfo, error) {
		if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: uint64(room), Max: old.Max}); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
				t.Fatal(err)
			}
		}()
		got, _, err := RenewAndSave(ctx, e.sess, testCID(t), cn, "app", path, boot)
		return got, err
	}
	if _, err := renew(fi.Size() - 1); err == nil || !strings.Contains(err.Error(), "none is requested") {
		t.Errorf("without room for the certificate: %v", err)
	}
	got, err := renew(fi.Size() + renewProbeMargin)
	if err != nil {
		t.Fatalf("with room for the certificate: %v", err)
	}
	if bytes.Equal(got.SelfCert, boot.SelfCert) || !bytes.Equal(savedCert(t, path), got.SelfCert) {
		t.Error("the renewed certificate is not the saved one")
	}
}

// The cached certificate is a link to a volume that is not mounted: nothing is asked of the
// control plane, and the link stays. Once the volume is there, a renewal is saved on it.
func TestEnrollKeepsALink(t *testing.T) {
	e := newExpiredCA(t, 0)
	dir := t.TempDir()
	path := ClientCertPath(dir, "app")
	const cn, target = "save3.expired.test", "volume/client.boot"
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	wantLink := func() {
		t.Helper()
		if to, err := os.Readlink(path); err != nil || to != target {
			t.Fatalf("the link to %s is now %q, %v", target, to, err)
		}
	}
	token := e.token(t, time.Hour)
	if err := os.WriteFile(BootstrapTokenPath(dir, "app"), token, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := Enroll(ctx, e.sess, testCID(t), cn, token, "app", path, ca.CAPinPolicy{}); err == nil {
		t.Error("Enroll enrolled over a link that leads nowhere")
	}
	if _, err := EnrollFromDataDir(ctx, e.sess, testCID(t), dir, "app", cn, false, nil); err == nil {
		t.Error("EnrollFromDataDir enrolled over a link that leads nowhere")
	}
	e.wantToken(t, token, ca.BootstrapTokenUnused, 0)
	wantLink()
	if err := os.Symlink("not-mounted/pin", CAPinPath(dir, "app")); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadCAPinPolicy(CAPinPath(dir, "app"), false); err == nil {
		t.Error("a pin file behind a link that leads nowhere was taken for no pins")
	}

	first, err := ca.BootstrapProtocol(ctx, testCID(t), e.sess, "ed25519", cn, token, "app", ca.CAPinPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	dumped, err := first.DumpResult()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "volume"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, target), dumped, 0o600); err != nil {
		t.Fatal(err)
	}
	renewed, _, err := RenewAndSave(ctx, e.sess, testCID(t), cn, "app", path, first)
	if err != nil {
		t.Fatal(err)
	}
	wantLink()
	if !bytes.Equal(savedCert(t, filepath.Join(dir, target)), renewed.SelfCert) {
		t.Error("the renewed certificate is not on the volume")
	}

	// The lock is that of the file, not of the link.
	unlock, err := lockRenewal(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	if u, err := lockRenewal(short, filepath.Join(dir, target)); err == nil {
		u()
		t.Error("the file was locked twice, through the link and directly")
	}
	unlock()

	// Nothing is asked for when the directory behind the link does not take the file.
	if err := os.Mkdir(filepath.Join(dir, target)+".probe", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, target)+".probe/x", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := RenewAndSave(ctx, e.sess, testCID(t), cn, "app", path, renewed); err == nil || !strings.Contains(err.Error(), "none is requested") {
		t.Errorf("renewal that cannot be saved: %v", err)
	}
}

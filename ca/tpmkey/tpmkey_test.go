package tpmkey_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxudstpm"

	"github.com/on-keyday/kscale/ca"
	"github.com/on-keyday/kscale/ca/storage"
	"github.com/on-keyday/kscale/ca/storage/index"
	"github.com/on-keyday/kscale/ca/tpmkey"
	"github.com/on-keyday/kscale/client"
	pbca "github.com/on-keyday/kscale/protobuf/proto/ca"
	"github.com/on-keyday/objtrsf/objproto"
	objtransport "github.com/on-keyday/objtrsf/transport"
)

var _ ca.KeyStore = (*tpmkey.Store)(nil)
var _ ca.SavedKey = (*tpmkey.Key)(nil)

// newTPM starts an emulated TPM that has never been used and returns how to open it. It has
// no resource manager, so a key that is not unloaded shows up as a TPM out of memory.
func newTPM(t *testing.T) func() (transport.TPMCloser, error) {
	t.Helper()
	bin, err := exec.LookPath("swtpm")
	if err != nil {
		t.Skip("swtpm is not installed")
	}
	dir, err := os.MkdirTemp("", "swtpm") // not t.TempDir: a socket's path has to be short
	if err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "s")
	var log bytes.Buffer
	cmd := exec.Command(bin, "socket", "--tpm2", "--tpmstate", "dir="+dir,
		"--server", "type=unixio,path="+sock, "--flags", "not-need-init,startup-clear")
	cmd.Stdout, cmd.Stderr = &log, &log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		_ = os.RemoveAll(dir)
	})
	open := func() (transport.TPMCloser, error) { return linuxudstpm.Open(sock) }
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if _, err := os.Stat(sock); err == nil {
			return open
		}
		if time.Now().After(deadline) {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatalf("swtpm did not start: %s", log.String())
		}
	}
}

type caEnv struct {
	ca   *ca.CA
	sess objproto.Endpoint
}

func newCA(t *testing.T) *caEnv {
	t.Helper()
	dir := t.TempDir()
	secret := bytes.Repeat([]byte{7}, 32)
	if err := os.Mkdir(filepath.Join(dir, "storage"), 0o700); err != nil {
		t.Fatal(err)
	}
	st, err := storage.NewDirStorage(filepath.Join(dir, "storage"), time.Now, bytes.Clone(secret))
	if err != nil {
		t.Fatal(err)
	}
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ca.NewSelfSignedCA(priv, "Test CA", st, filepath.Join(dir, "ca_state.dat"), bytes.Clone(secret))
	if err != nil {
		t.Fatal(err)
	}
	peer, self := objtransport.InMemoryPipeSession(slog.Default())
	go func() {
		for conn := range peer.GetNewActiveConnectionChannel() {
			_, _ = c.CAHandshake(context.Background(), slog.Default(), conn, "server", ca.EqualAppName, func(string) error { return nil })
			conn.Close()
		}
	}()
	return &caEnv{ca: c, sess: self}
}

func cid(t *testing.T) objproto.ConnectionID {
	t.Helper()
	id, err := objproto.NewRandomConnectionID("mock", netip.MustParseAddrPort("192.0.2.1:8080"))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

const nodeName = "n1.tpm.test"

func (e *caEnv) enroll(t *testing.T, keys ca.KeyStore) *ca.BootstrapInfo {
	t.Helper()
	token, err := e.ca.GenerateBootstrapToken(time.Minute, "app", ".tpm.test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	boot, err := ca.BootstrapProtocolWithKeys(context.Background(), cid(t), e.sess, keys, nodeName, token, "app", ca.CAPinPolicy{})
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	return boot
}

func (e *caEnv) handshake(t *testing.T, boot *ca.BootstrapInfo) {
	t.Helper()
	conn, err := ca.HandshakeProtocol(context.Background(), e.sess, cid(t), "client", "app", boot)
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	conn.Close()
}

func (e *caEnv) renew(t *testing.T, boot *ca.BootstrapInfo) *ca.BootstrapInfo {
	t.Helper()
	renewed, err := ca.UpdateCertProtocol(context.Background(), e.sess, cid(t), nodeName, "app", boot)
	if err != nil {
		t.Fatalf("renew: %v", err)
	}
	return renewed
}

func dump(t *testing.T, boot *ca.BootstrapInfo) []byte {
	t.Helper()
	data, err := boot.DumpResult()
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// wantKeyInTPM checks that boot's certificate is for a TPM key and that its file does not
// hold a private key.
func wantKeyInTPM(t *testing.T, boot *ca.BootstrapInfo) {
	t.Helper()
	if _, ok := boot.PrivateKey.(*tpmkey.Key); !ok {
		t.Fatalf("private key is %T, want one in the TPM", boot.PrivateKey)
	}
	cert, err := x509.ParseCertificate(boot.SelfCert)
	if err != nil {
		t.Fatal(err)
	}
	if pub, ok := cert.PublicKey.(*ecdsa.PublicKey); !ok || !pub.Equal(boot.PrivateKey.Public()) {
		t.Fatalf("certificate has key %T, want the TPM's", cert.PublicKey)
	}
	data := dump(t, boot)
	var info index.BootInfo
	if err := info.DecodeExact(data); err != nil {
		t.Fatal(err)
	}
	saved := info.SelfCert.PrivateKey
	if _, err := x509.ParsePKCS8PrivateKey(saved); err == nil {
		t.Fatal("the saved private key is PKCS#8")
	}
	if _, err := x509.ParseECPrivateKey(saved); err == nil {
		t.Fatal("the saved private key is a plain EC key")
	}
	if len(saved) == 0 {
		t.Fatal("nothing was saved for the private key")
	}
}

// Enroll, save, load, connect and renew, several times: with three object slots in the TPM,
// a key left loaded would stop it.
func TestEnrollSaveLoadHandshakeRenew(t *testing.T) {
	e := newCA(t)
	open := newTPM(t)
	boot := e.enroll(t, tpmkey.New(open))
	for range 4 {
		wantKeyInTPM(t, boot)
		loaded, err := ca.LoadCertInfoWithKeys(dump(t, boot), tpmkey.New(open)) // as after a restart
		if err != nil {
			t.Fatalf("load: %v", err)
		}
		wantKeyInTPM(t, loaded)
		e.handshake(t, loaded)
		boot = e.renew(t, loaded)
		if boot.PrivateKey.Public().(*ecdsa.PublicKey).Equal(loaded.PrivateKey.Public()) {
			t.Fatal("the renewal kept the key")
		}
	}
}

func TestSavedKeyOfAnotherTPM(t *testing.T) {
	e := newCA(t)
	saved := dump(t, e.enroll(t, tpmkey.New(newTPM(t))))
	if _, err := ca.LoadCertInfoWithKeys(saved, tpmkey.New(newTPM(t))); !errors.Is(err, tpmkey.ErrWrongTPM) {
		t.Fatalf("err = %v, want ErrWrongTPM", err)
	}
}

func TestSavedKeyAfterTPMClear(t *testing.T) {
	e := newCA(t)
	open := newTPM(t)
	saved := dump(t, e.enroll(t, tpmkey.New(open)))
	tpm, err := open()
	if err != nil {
		t.Fatal(err)
	}
	defer tpm.Close()
	if _, err := (tpm2.Clear{AuthHandle: tpm2.AuthHandle{Handle: tpm2.TPMRHLockout, Auth: tpm2.PasswordAuth(nil)}}).Execute(tpm); err != nil {
		t.Fatalf("clear: %v", err)
	}
	if _, err := ca.LoadCertInfoWithKeys(saved, tpmkey.New(open)); !errors.Is(err, tpmkey.ErrWrongTPM) {
		t.Fatalf("err = %v, want ErrWrongTPM", err)
	}
}

// Without the TPM store the file is refused, and says why.
func TestSavedKeyNeedsTheTPMStore(t *testing.T) {
	e := newCA(t)
	saved := dump(t, e.enroll(t, tpmkey.New(newTPM(t))))
	if _, err := ca.LoadCertInfo(saved); !errors.Is(err, ca.ErrKeyElsewhere) {
		t.Fatalf("err = %v, want ErrKeyElsewhere", err)
	}
}

// A node enrolled with its key in the file keeps its identity when the TPM is selected, and
// its next key is in the TPM.
func TestFileKeyMovesToTPM(t *testing.T) {
	e := newCA(t)
	store := tpmkey.New(newTPM(t))
	loaded, err := ca.LoadCertInfoWithKeys(dump(t, e.enroll(t, nil)), store)
	if err != nil {
		t.Fatal(err)
	}
	e.handshake(t, loaded)
	renewed := e.renew(t, loaded)
	wantKeyInTPM(t, renewed)
	e.handshake(t, renewed)
}

// The attributes that the TPM gave the key are those of one that cannot leave it.
func TestKeyCannotBeDuplicated(t *testing.T) {
	key, err := tpmkey.New(newTPM(t)).NewKey()
	if err != nil {
		t.Fatal(err)
	}
	attrs := tpmkey.Attributes(t, key.(*tpmkey.Key))
	if !attrs.FixedTPM || !attrs.FixedParent || !attrs.SensitiveDataOrigin || attrs.Decrypt || !attrs.SignEncrypt {
		t.Fatalf("attributes %+v", attrs)
	}
	digest := sha256.Sum256(nil)
	if _, err := key.Sign(nil, digest[:20], nil); err == nil {
		t.Fatal("signed something that is not a SHA-256 digest")
	}
}

func TestDamagedSavedKey(t *testing.T) {
	store := tpmkey.New(newTPM(t))
	key, err := store.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	saved, err := key.(*tpmkey.Key).MarshalSavedKey()
	if err != nil {
		t.Fatal(err)
	}
	for i := range saved {
		if i%16 != 0 && i != len(saved)-1 {
			continue
		}
		damaged := bytes.Clone(saved)
		damaged[i] ^= 0x40
		if _, err := store.LoadKey(damaged); err == nil {
			t.Fatalf("loaded with byte %d damaged", i)
		}
	}
	if _, err := store.LoadKey(saved); err != nil {
		t.Fatalf("the undamaged key: %v", err)
	}
}

func TestDeviceWithoutTPM(t *testing.T) {
	if _, err := tpmkey.Device(filepath.Join(t.TempDir(), "tpmrm0")).NewKey(); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("err = %v, want not exist", err)
	}
}

// What docs/node-key.md says to do when the TPM is cleared or replaced, on a data directory
// as an agent has it: nothing is replaced on its own, a new token alone is refused and stays
// good, and with the old certificate revoked it enrolls the name again.
func TestRecoveryAfterTPMClear(t *testing.T) {
	e := newCA(t)
	open := newTPM(t)
	store := tpmkey.New(open)
	dir := t.TempDir()
	path := client.ClientCertPath(dir, "app")
	enroll := func() (*ca.BootstrapInfo, error) {
		return client.EnrollFromDataDir(context.Background(), e.sess, cid(t), dir, "app", nodeName, false, store)
	}
	putToken := func() {
		t.Helper()
		token, err := e.ca.GenerateBootstrapToken(time.Minute, "app", ".tpm.test", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(client.BootstrapTokenPath(dir, "app"), token, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	putToken()
	first, err := enroll()
	if err != nil {
		t.Fatal(err)
	}
	e.handshake(t, first)
	cached, err := enroll()
	if err != nil || !bytes.Equal(cached.SelfCert, first.SelfCert) {
		t.Fatalf("the cached certificate was not used: %v", err)
	}
	wantKeyInTPM(t, cached)
	saved, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	tpm, err := open()
	if err != nil {
		t.Fatal(err)
	}
	_, err = tpm2.Clear{AuthHandle: tpm2.AuthHandle{Handle: tpm2.TPMRHLockout, Auth: tpm2.PasswordAuth(nil)}}.Execute(tpm)
	tpm.Close()
	if err != nil {
		t.Fatalf("clear: %v", err)
	}
	putToken()
	if _, err := enroll(); !errors.Is(err, tpmkey.ErrWrongTPM) {
		t.Fatalf("err = %v, want ErrWrongTPM", err)
	}
	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(after, saved) {
		t.Fatalf("the saved certificate changed (%v)", err)
	}

	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	var refused *ca.HandshakeRejectedError
	if _, err := enroll(); !errors.As(err, &refused) || refused.Code != pbca.HandshakeRejectCode_REJECT_NAME_IN_USE {
		t.Fatalf("err = %v, want that the name is in use", err)
	}
	if err := e.ca.RevokeCertificate(nodeName); err != nil {
		t.Fatal(err)
	}
	again, err := enroll()
	if err != nil {
		t.Fatalf("enroll again with the refused token: %v", err)
	}
	wantKeyInTPM(t, again)
	e.handshake(t, again)
}

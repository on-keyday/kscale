package client

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/on-keyday/kscale/ca"
)

// memKeys is a key store that keeps its keys in memory and saves only their numbers, as a
// TPM would.
type memKeys struct{ keys map[string]*ecdsa.PrivateKey }

type memKey struct {
	*ecdsa.PrivateKey
	name string
}

var errNoSuchKey = errors.New("no such key in this store")

func newMemKeys() *memKeys { return &memKeys{keys: map[string]*ecdsa.PrivateKey{}} }

func (k memKey) MarshalSavedKey() ([]byte, error) { return []byte(k.name), nil }

func (m *memKeys) NewKey() (crypto.Signer, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	name := "key " + rand.Text()
	m.keys[name] = key
	return memKey{key, name}, nil
}

func (m *memKeys) LoadKey(saved []byte) (crypto.Signer, error) {
	key := m.keys[string(saved)]
	if key == nil {
		return nil, errNoSuchKey
	}
	return memKey{key, string(saved)}, nil
}

func (e *expiredCA) enrollKeys(t *testing.T, cn, path string, token []byte, keys ca.KeyStore) (*ca.BootstrapInfo, error) {
	t.Helper()
	return EnrollWithKeys(context.Background(), e.sess, testCID(t), cn, token, "app", path, ca.CAPinPolicy{}, keys)
}

func TestEnrollWithKeysCachesAndRenewsInTheStore(t *testing.T) {
	e := newExpiredCA(t, 0)
	const cn = "keys.expired.test"
	path := filepath.Join(t.TempDir(), "cert")
	store := newMemKeys()
	// Shorter than the hour a renewal gives, so that the renewed one is the newer.
	first, err := e.enrollKeys(t, cn, path, e.token(t, 30*time.Minute), store)
	if err != nil {
		t.Fatal(err)
	}
	cached, err := e.enrollKeys(t, cn, path, nil, store)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(cached.SelfCert, first.SelfCert) {
		t.Fatal("the cached certificate was not used")
	}
	renewed, ran, err := RenewAndSave(context.Background(), e.sess, testCID(t), cn, "app", path, cached)
	if err != nil || !ran {
		t.Fatalf("renew: ran %v, %v", ran, err)
	}
	if _, ok := renewed.PrivateKey.(memKey); !ok {
		t.Fatalf("the renewed key is %T, want one of the store", renewed.PrivateKey)
	}
	// The holder of the certificate from before the renewal finds the saved one, instead of
	// renewing its own again (renewLocks says what that would cost).
	got, ran, err := RenewAndSave(context.Background(), e.sess, testCID(t), cn, "app", path, first)
	if err != nil || ran || !bytes.Equal(got.SelfCert, renewed.SelfCert) {
		t.Fatalf("a stale holder: ran %v, %v", ran, err)
	}
	if err := e.handshake(t, renewed); err != nil {
		t.Fatal(err)
	}
}

// A cached certificate whose key the store does not have stops the enrollment, token or
// not, and stays where it is.
func TestEnrollWithKeysOfAnotherStore(t *testing.T) {
	e := newExpiredCA(t, 0)
	const cn = "moved.expired.test"
	path := filepath.Join(t.TempDir(), "cert")
	if _, err := e.enrollKeys(t, cn, path, e.token(t, time.Hour), newMemKeys()); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.enrollKeys(t, cn, path, e.token(t, time.Hour), newMemKeys()); !errors.Is(err, errNoSuchKey) {
		t.Fatalf("err = %v, want the store's", err)
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("the saved certificate changed (%v)", err)
	}
}

// A process that holds a certificate with its key in the file does not renew over a file
// that another process has since moved to a store its own does not have. A
// file that is only broken is still replaced.
func TestRenewKeepsAFileWithItsKeyElsewhere(t *testing.T) {
	e := newExpiredCA(t, 0)
	const cn = "elsewhere.expired.test"
	path := filepath.Join(t.TempDir(), "cert")
	inFile := e.enroll(t, cn, path, 30*time.Minute)
	moved := *inFile
	moved.Keys = newMemKeys()
	if _, ran, err := RenewAndSave(context.Background(), e.sess, testCID(t), cn, "app", path, &moved); err != nil || !ran {
		t.Fatalf("renew into the store: ran %v, %v", ran, err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	other := *inFile
	other.Keys = newMemKeys()
	if _, _, err := RenewAndSave(context.Background(), e.sess, testCID(t), cn, "app", path, &other); !errors.Is(err, ca.ErrKeyNotLoaded) {
		t.Fatalf("err = %v, want ErrKeyNotLoaded", err)
	}
	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(before, after) {
		t.Fatalf("the saved certificate changed (%v)", err)
	}
	if err := os.WriteFile(path, []byte("broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ran, err := RenewAndSave(context.Background(), e.sess, testCID(t), cn, "app", path, inFile); err != nil || !ran {
		t.Fatalf("renew over a broken file: ran %v, %v", ran, err)
	}
}

// Of two processes that enroll at once, the one that waited does not enroll over the
// certificate of the other when it cannot load its key.
func TestEnrollThatWaitedKeepsAFileWithItsKeyElsewhere(t *testing.T) {
	e := newExpiredCA(t, 0)
	const cn = "waited.expired.test"
	path := filepath.Join(t.TempDir(), "cert")
	token := e.token(t, time.Hour)
	first, err := e.enrollKeys(t, cn, "", token, newMemKeys())
	if err != nil {
		t.Fatal(err)
	}
	unlock, err := lockRenewal(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := EnrollWithKeys(context.Background(), e.sess, testCID(t), cn, token, "app", path, ca.CAPinPolicy{}, newMemKeys())
		done <- err
	}()
	time.Sleep(200 * time.Millisecond) // it has found no file by now, and waits for the lock
	dumped, err := first.DumpResult()
	if err == nil {
		err = os.WriteFile(path, dumped, 0o600)
	}
	unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, ca.ErrKeyNotLoaded) {
		t.Fatalf("err = %v, want ErrKeyNotLoaded", err)
	}
	e.wantToken(t, token, ca.BootstrapTokenUnconfirmed, 1)
	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(dumped, after) {
		t.Fatalf("the saved certificate changed (%v)", err)
	}
}

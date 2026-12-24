package client

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/asn1"
	"errors"
	"flag"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/on-keyday/kscale/ca"
	"github.com/on-keyday/kscale/ca/storage/index"
	"github.com/on-keyday/kscale/ca/tpmkey"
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

// memKeyFile is the saved form of a memKey; its OID is not the TPM's.
type memKeyFile struct {
	Type asn1.ObjectIdentifier
	Name string
}

func (m *memKeys) NewKey() (crypto.Signer, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	saved, err := asn1.Marshal(memKeyFile{asn1.ObjectIdentifier{2, 999, 1}, rand.Text()})
	if err != nil {
		return nil, err
	}
	name := string(saved)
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
	for name, keys := range map[string]ca.KeyStore{"another store": newMemKeys(), "no store": nil} {
		other := *inFile
		other.Keys = keys
		_, _, err := RenewAndSave(context.Background(), e.sess, testCID(t), cn, "app", path, &other)
		if !errors.Is(err, ca.ErrKeyNotLoaded) || errors.Is(err, ca.ErrKeyElsewhere) != (keys == nil) {
			t.Fatalf("%s: err = %v, want ErrKeyNotLoaded", name, err)
		}
		if after, err := os.ReadFile(path); err != nil || !bytes.Equal(before, after) {
			t.Fatalf("%s: the saved certificate changed (%v)", name, err)
		}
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

// A file whose key is neither a key nor a store's reference to one is of use to nobody: a
// process that holds a good certificate replaces it, whatever its store is.
func TestRenewReplacesADamagedKey(t *testing.T) {
	for name, keys := range map[string]ca.KeyStore{"file": nil, "store": newMemKeys()} {
		t.Run(name, func(t *testing.T) {
			e := newExpiredCA(t, 0)
			const cn = "damaged.expired.test"
			path := filepath.Join(t.TempDir(), "cert")
			boot, err := e.enrollKeys(t, cn, path, e.token(t, 30*time.Minute), keys)
			if err != nil {
				t.Fatal(err)
			}
			// As it was before the store was selected, damaged since.
			var info index.BootInfo
			saved, err := e.enroll(t, "other.expired.test", "", time.Hour).DumpResult()
			if err != nil {
				t.Fatal(err)
			}
			if err := info.DecodeExact(saved); err != nil {
				t.Fatal(err)
			}
			info.SelfCert.PrivateKey[0] ^= 0x40
			damaged, err := info.Encode()
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, damaged, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := e.enrollKeys(t, cn, path, nil, keys); err == nil || errors.Is(err, ca.ErrKeyNotLoaded) {
				t.Fatalf("load: err = %v, want that the key is damaged", err)
			}
			renewed, ran, err := RenewAndSave(context.Background(), e.sess, testCID(t), cn, "app", path, boot)
			if err != nil || !ran {
				t.Fatalf("renew: ran %v, %v", ran, err)
			}
			if got := CachedCert(path, keys); got == nil || !bytes.Equal(got.SelfCert, renewed.SelfCert) {
				t.Fatal("the damaged file was not replaced")
			}
		})
	}
}

// What a client with a store reads again on a reconnect is what another process renewed.
func TestCachedCertReadsTheStore(t *testing.T) {
	e := newExpiredCA(t, 0)
	const cn = "cached.expired.test"
	path := filepath.Join(t.TempDir(), "cert")
	store := newMemKeys()
	boot, err := e.enrollKeys(t, cn, path, e.token(t, 30*time.Minute), store)
	if err != nil {
		t.Fatal(err)
	}
	renewed, _, err := RenewAndSave(context.Background(), e.sess, testCID(t), cn, "app", path, boot)
	if err != nil {
		t.Fatal(err)
	}
	got := CachedCert(path, store)
	if got == nil || !bytes.Equal(got.SelfCert, renewed.SelfCert) {
		t.Fatal("CachedCert did not return the renewed certificate")
	}
	if err := e.handshake(t, got); err != nil {
		t.Fatal(err)
	}
	if CachedCert(path, nil) != nil {
		t.Fatal("loaded without the store")
	}
}

func TestKeyStoreFlag(t *testing.T) {
	parse := func(args ...string) (ca.KeyStore, error) {
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		keys := KeyStoreFlag(fs)
		err := fs.Parse(args)
		return *keys, err
	}
	for _, args := range [][]string{nil, {"--key-store=file"}, {"--key-store", "tpm", "--key-store", "file"}} {
		if keys, err := parse(args...); err != nil || keys != nil {
			t.Errorf("%q: %T, %v; want the file (nil)", args, keys, err)
		}
	}
	keys, err := parse("--key-store=tpm")
	if _, ok := keys.(*tpmkey.Store); err != nil || !ok {
		t.Errorf("tpm: %T, %v", keys, err)
	}
	for _, v := range []string{"", "TPM", "disk"} {
		if _, err := parse("--key-store=" + v); err == nil {
			t.Errorf("%q was accepted", v)
		}
	}
}

// failingKeys is a store that cannot make a key.
type failingKeys struct {
	*memKeys
	calls int
}

func (f *failingKeys) NewKey() (crypto.Signer, error) {
	f.calls++
	return nil, errors.New("no TPM here")
}

// lockedBuffer is written by the goroutines of the CA's connections too, which log when an
// enrollment is already over for the client.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) Reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.b.Reset()
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// With a store selected, a certificate whose key is in the file is used also when the store
// fails, and the log says once what will become of it.
func TestKeyInFileWithAStoreSelected(t *testing.T) {
	var log lockedBuffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	defer slog.SetDefault(prev)

	e := newExpiredCA(t, 0)
	broken := &failingKeys{memKeys: newMemKeys()}
	for name, c := range map[string]struct {
		keys ca.KeyStore
		want string
	}{
		"working": {newMemKeys(), "the next renewal replaces it"},
		"failing": {broken, "no TPM here"},
	} {
		cn := name + ".expired.test"
		path := filepath.Join(t.TempDir(), "cert")
		first := e.enroll(t, cn, path, time.Hour)
		log.Reset()
		for range 3 {
			got, err := e.enrollKeys(t, cn, path, nil, c.keys)
			if err != nil || !bytes.Equal(got.SelfCert, first.SelfCert) {
				t.Fatalf("%s: the certificate in the file was not used: %v", name, err)
			}
		}
		if n := strings.Count(log.String(), "still in the certificate file"); n != 1 || !strings.Contains(log.String(), c.want) {
			t.Fatalf("%s: logged %d times, want once with %q:\n%s", name, n, c.want, log.String())
		}
	}
	if broken.calls != 1 {
		t.Fatalf("the failing store was asked %d times, want once", broken.calls)
	}
}

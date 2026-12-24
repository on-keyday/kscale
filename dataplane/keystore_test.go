package dataplane

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/on-keyday/kscale/ca"
	"github.com/on-keyday/kscale/ca/storage"
	"github.com/on-keyday/kscale/client"
	"github.com/on-keyday/objtrsf/objproto"
	"github.com/on-keyday/objtrsf/transport"
)

// flakyKeys is a key store outside the certificate file that can be made to fail, as a TPM
// whose device is not there yet.
type flakyKeys struct {
	mu     sync.Mutex
	err    error
	failed int
	keys   map[string]*ecdsa.PrivateKey
}

type flakyKey struct {
	*ecdsa.PrivateKey
	saved []byte
}

func (k flakyKey) MarshalSavedKey() ([]byte, error) { return k.saved, nil }

func (s *flakyKeys) NewKey() (crypto.Signer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		s.failed++
		return nil, s.err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	saved, err := asn1.Marshal(struct {
		Type asn1.ObjectIdentifier
		Name string
	}{asn1.ObjectIdentifier{2, 999, 1}, rand.Text()})
	if err != nil {
		return nil, err
	}
	s.keys[string(saved)] = key
	return flakyKey{key, saved}, nil
}

func (s *flakyKeys) LoadKey(saved []byte) (crypto.Signer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if key := s.keys[string(saved)]; key != nil {
		return flakyKey{key, saved}, nil
	}
	return nil, errors.New("no such key")
}

func (s *flakyKeys) has(pub crypto.PublicKey) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, key := range s.keys {
		if key.PublicKey.Equal(pub) {
			return true
		}
	}
	return false
}

// Run enrolls and connects with a key of Config.Keys, finds it again after a restart, and
// goes on trying while the store fails.
func TestRunKeepsItsKeyInTheStore(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	caDir := t.TempDir()
	secret := bytes.Repeat([]byte{7}, 32)
	if err := os.Mkdir(filepath.Join(caDir, "storage"), 0o700); err != nil {
		t.Fatal(err)
	}
	st, err := storage.NewDirStorage(filepath.Join(caDir, "storage"), time.Now, bytes.Clone(secret))
	if err != nil {
		t.Fatal(err)
	}
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ca.NewSelfSignedCA(priv, "Test CA", st, filepath.Join(caDir, "ca_state.dat"), bytes.Clone(secret))
	if err != nil {
		t.Fatal(err)
	}
	probe, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := probe.LocalAddr().(*net.UDPAddr).AddrPort()
	probe.Close()
	server, err := transport.UDPEndpoint(logger, netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), addr.Port()), objproto.EndpointModeServer)
	if err != nil {
		t.Fatal(err)
	}
	connected := make(chan *x509.Certificate, 16)
	go func() {
		for conn := range server.GetNewActiveConnectionChannel() {
			res, err := c.CAHandshake(t.Context(), logger, conn, "server", ca.EqualAppName, func(string) error { return nil })
			if err == nil && res.Certificate != nil {
				connected <- res.Certificate
			}
			conn.Close()
		}
	}()

	store := &flakyKeys{keys: map[string]*ecdsa.PrivateKey{}, err: errors.New("no TPM yet")}
	cfg := Config{Addr: addr.String(), DataDir: t.TempDir(), Node: "n1", App: "test", Domain: "example.test", Hooks: nopHooks{}, Keys: store}
	token, err := c.GenerateBootstrapToken(time.Minute, "test", ".test.dp.system.example.test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	tokenPath := client.BootstrapTokenPath(cfg.DataDir, "test")
	if err := os.WriteFile(tokenPath, token, 0o600); err != nil {
		t.Fatal(err)
	}
	start := func() (stop func()) {
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- Run(ctx, cfg, logger) }()
		return func() {
			t.Helper()
			cancel()
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Fatalf("Run ended by itself: %v", err)
			}
		}
	}
	wantConnected := func(when string) {
		t.Helper()
		select {
		case cert := <-connected:
			if !store.has(cert.PublicKey) {
				t.Fatalf("%s: connected with a %T that is not in the store", when, cert.PublicKey)
			}
		case <-time.After(20 * time.Second):
			t.Fatalf("%s: not connected", when)
		}
	}

	stop := start()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		store.mu.Lock()
		failed := store.failed
		if failed > 0 {
			store.err = nil
		}
		store.mu.Unlock()
		if failed > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the store was not asked for a key")
		}
	}
	wantConnected("once the store works")
	stop()
	for len(connected) > 0 {
		<-connected
	}

	if err := os.Remove(tokenPath); err != nil {
		t.Fatal(err)
	}
	stop = start()
	wantConnected("after a restart, without a token")
	stop()
}

// The ServerID is the one that l4lb and the control plane have for the name already.
func TestServerIDFromCN(t *testing.T) {
	for cn, want := range map[string]uint32{ // murmur3.Sum32
		"":                                   1,
		"a":                                  0x3c2569b2,
		"ab":                                 0x9bbfd75f,
		"abc":                                0xb3dd93fa,
		"node1.l4lb.dp.system.kscale.local":  0xb3805dbf,
		"s1.popcache.dp.system.kscale.local": 0x46b81f4e,
	} {
		if got := serverIDFromCN(cn); got != want {
			t.Errorf("%q: %#x, want %#x", cn, got, want)
		}
	}
}

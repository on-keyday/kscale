package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/ca"
	"github.com/on-keyday/kscale/ca/storage"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/service/certificate"
	"github.com/on-keyday/objtrsf/objproto"
	"github.com/on-keyday/objtrsf/transport"
)

func newCA(t *testing.T, cn string) *ca.CA {
	t.Helper()
	dir := t.TempDir()
	secret := bytes.Repeat([]byte{3}, 32)
	if err := os.MkdirAll(filepath.Join(dir, "storage"), 0o700); err != nil {
		t.Fatal(err)
	}
	st, err := storage.NewDirStorage(filepath.Join(dir, "storage"), time.Now, secret)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	_, priv, _ := ed25519.GenerateKey(nil)
	c, err := ca.NewSelfSignedCA(priv, cn, st, filepath.Join(dir, "ca_state.dat"), secret)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// serveCA answers bootstrap handshakes with c over an in-memory transport and
// returns the client side.
func serveCA(t *testing.T, c *ca.CA) objproto.Endpoint {
	t.Helper()
	server, clientEP := transport.InMemoryPipeSession(slog.Default())
	go func() {
		for conn := range server.GetNewActiveConnectionChannel() {
			_, _ = c.CAHandshake(context.Background(), slog.Default(), conn, "server", ca.EqualAppName, func(string) error { return nil })
			conn.Close()
		}
	}()
	return clientEP
}

func mockCID(t *testing.T) objproto.ConnectionID {
	t.Helper()
	cid, err := objproto.NewRandomConnectionID("mock", netip.MustParseAddrPort("127.0.0.1:8080"))
	if err != nil {
		t.Fatal(err)
	}
	return cid
}

// writeToken mints a token from c and writes it where EnrollFromDataDir reads it.
func writeToken(t *testing.T, c *ca.CA, dataDir, role string) {
	t.Helper()
	tok, err := c.GenerateBootstrapToken(time.Minute, role, ".suffix", 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(BootstrapTokenPath(dataDir, role), tok, 0o600); err != nil {
		t.Fatal(err)
	}
}

// The pin `cli --resource certificate --op ca` prints (public_key_pin), put in
// bootstrap.<role>.ca-pin, lets the client enroll with --require-ca-pin, and the
// cert it caches trusts that CA.
func TestEnrollFromDataDir_PinFromCAInfo(t *testing.T) {
	c := newCA(t, "kscale Root CA")
	ep := serveCA(t, c)
	h := &certificate.Handlers{CAInfo: c.CAInfo}
	resp, err := h.CaInfo(context.Background(), &pbaccess.ResourceCertificateActionCaInfoArgsDTO{})
	if err != nil {
		t.Fatal(err)
	}
	if resp.PublicKeyPin == "" {
		t.Fatal("ca_info returned no public_key_pin")
	}
	dir := t.TempDir()
	writeToken(t, c, dir, "app")
	if err := os.WriteFile(CAPinPath(dir, "app"), []byte(resp.PublicKeyPin+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	boot, err := EnrollFromDataDir(context.Background(), ep, mockCID(t), dir, "app", "node.suffix", true, nil)
	if err != nil {
		t.Fatalf("enroll with the pin from ca_info: %v", err)
	}
	if !bytes.Equal(boot.CACert, c.CACertificate()) {
		t.Fatal("trust anchor is not the pinned CA")
	}
	saved, err := os.ReadFile(ClientCertPath(dir, "app"))
	if err != nil {
		t.Fatalf("enrolled cert was not cached: %v", err)
	}
	loaded, err := ca.LoadCertInfo(saved)
	if err != nil || !bytes.Equal(loaded.CACert, c.CACertificate()) {
		t.Fatalf("cached trust anchor differs (err=%v)", err)
	}
}

// WriteCAPin (what the control plane writes beside a token it writes) produces a
// file that enrolls against that CA.
func TestEnrollFromDataDir_PinFileFromWriteCAPin(t *testing.T) {
	c := newCA(t, "kscale Root CA")
	ep := serveCA(t, c)
	dir := t.TempDir()
	writeToken(t, c, dir, "app")
	if err := WriteCAPin(CAPinPath(dir, "app"), c.CACertificate()); err != nil {
		t.Fatal(err)
	}
	if _, err := EnrollFromDataDir(context.Background(), ep, mockCID(t), dir, "app", "node.suffix", true, nil); err != nil {
		t.Fatalf("enroll with the written pin: %v", err)
	}
}

// A control plane impersonated by a peer with its own CA: the client's pin names
// the real CA, so enrolling fails and caches nothing.
func TestEnrollFromDataDir_MITMCANotCached(t *testing.T) {
	impostor, real := newCA(t, "impostor"), newCA(t, "kscale Root CA")
	ep := serveCA(t, impostor)
	dir := t.TempDir()
	writeToken(t, impostor, dir, "app")
	if err := WriteCAPin(CAPinPath(dir, "app"), real.CACertificate()); err != nil {
		t.Fatal(err)
	}
	boot, err := EnrollFromDataDir(context.Background(), ep, mockCID(t), dir, "app", "node.suffix", false, nil)
	if !errors.Is(err, ca.ErrCAPinMismatch) || boot != nil {
		t.Fatalf("err = %v, want ErrCAPinMismatch and no BootstrapInfo", err)
	}
	if _, err := os.Stat(ClientCertPath(dir, "app")); !os.IsNotExist(err) {
		t.Fatalf("a cert from the impostor was cached (stat: %v)", err)
	}
}

func TestEnrollFromDataDir_PinFileRules(t *testing.T) {
	c := newCA(t, "kscale Root CA")
	ep := serveCA(t, c)
	ctx := context.Background()

	// No pin file: trust on first use, unless --require-ca-pin.
	dir := t.TempDir()
	writeToken(t, c, dir, "app")
	if _, err := EnrollFromDataDir(ctx, ep, mockCID(t), dir, "app", "node.suffix", true, nil); !errors.Is(err, ca.ErrCAPinRequired) {
		t.Fatalf("require without a pin file: err = %v, want ErrCAPinRequired", err)
	}
	if _, err := EnrollFromDataDir(ctx, ep, mockCID(t), dir, "app", "node.suffix", false, nil); err != nil {
		t.Fatalf("enroll without a pin file: %v", err)
	}

	// A pin file with no pin, or a bad one, is an error, not trust on first use:
	// refused before connecting (a fresh CommonName, so a fall back to trust on
	// first use would have enrolled).
	for name, content := range map[string]string{"empty": "# nothing\n", "bad": "sha256:xyz\n"} {
		dir := t.TempDir()
		writeToken(t, c, dir, "app")
		if err := os.WriteFile(CAPinPath(dir, "app"), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := EnrollFromDataDir(ctx, ep, mockCID(t), dir, "app", name+".suffix", false, nil)
		if err == nil || !strings.Contains(err.Error(), CAPinPath(dir, "app")) {
			t.Fatalf("%s pin file: err = %v, want an error naming the pin file", name, err)
		}
		if _, err := os.Stat(ClientCertPath(dir, "app")); !os.IsNotExist(err) {
			t.Fatalf("%s pin file: a cert was cached", name)
		}
	}
}

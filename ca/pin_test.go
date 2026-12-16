package ca_test

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/ca"
	"github.com/on-keyday/objtrsf/objproto"
)

func mustPin(t *testing.T, c *ca.CA) [sha256.Size]byte {
	t.Helper()
	s, err := ca.CAPin(c.CACertificate())
	if err != nil {
		t.Fatal(err)
	}
	pin, err := ca.ParseCAPin(s)
	if err != nil {
		t.Fatal(err)
	}
	return pin
}

func newMockCID(t *testing.T) objproto.ConnectionID {
	t.Helper()
	cid, err := objproto.NewRandomConnectionID("mock", netip.MustParseAddrPort("127.0.0.1:8080"))
	if err != nil {
		t.Fatal(err)
	}
	return cid
}

// The pin is sha256:<hex> of the CA certificate's SubjectPublicKeyInfo, the value
// kubeadm's --discovery-token-ca-cert-hash takes, and CAInfo reports the same one.
func TestCAPin_IsSHA256OfSPKI(t *testing.T) {
	c := standaloneCA(t, "CA pin")
	cert, err := x509.ParseCertificate(c.CACertificate())
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	want := "sha256:" + hex.EncodeToString(sum[:])
	got, err := ca.CAPin(c.CACertificate())
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("CAPin = %s, want %s", got, want)
	}
	if info := c.CAInfo(); info.PublicKeyPin != want {
		t.Fatalf("CAInfo().PublicKeyPin = %s, want %s", info.PublicKeyPin, want)
	}
}

func TestParseCAPinPolicy(t *testing.T) {
	a, b := standaloneCA(t, "CA A"), standaloneCA(t, "CA B")
	pa, _ := ca.CAPin(a.CACertificate())
	pb, _ := ca.CAPin(b.CACertificate())
	text := "# pins of the root CA\n" + pa + "  # current\n" + strings.ToUpper(pb[:7]) + pb[7:] + ",\n\n"
	// An upper-case prefix is not accepted; an upper-case hex is.
	if _, err := ca.ParseCAPinPolicy(text, false); err == nil {
		t.Fatal("accepted an upper-case SHA256: prefix")
	}
	text = "# pins of the root CA\n" + pa + "  # current\n" + "sha256:" + strings.ToUpper(pb[7:]) + ",\n\n"
	p, err := ca.ParseCAPinPolicy(text, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Pins) != 2 || p.Pins[0] != mustPin(t, a) || p.Pins[1] != mustPin(t, b) || !p.Require {
		t.Fatalf("parsed %d pins (require=%v)", len(p.Pins), p.Require)
	}
	for _, bad := range []string{"md5:00", "sha256:zz", "sha256:" + strings.Repeat("ab", 31), pa[7:]} {
		if _, err := ca.ParseCAPinPolicy(bad, false); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// Bootstrap against a CA server with each kind of pin policy. The server stands
// in for whoever answers the client: the real control plane, or a MITM with its
// own self-signed CA.
func TestBootstrap_CAPin(t *testing.T) {
	server, sess := commonSetup(t)
	other := standaloneCA(t, "Real CA") // the CA the client expects when server is a MITM
	ctx := context.Background()
	// Each bootstrap enrolls its own CommonName: the CA refuses to issue one twice.
	n := 0
	nextCN := func() string { n++; return fmt.Sprintf("node%d.suffix", n) }
	bootstrap := func(t *testing.T, pin ca.CAPinPolicy) (*ca.BootstrapInfo, error) {
		t.Helper()
		token, err := server.GenerateBootstrapToken(time.Minute, "app", "suffix", 10*time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		return ca.BootstrapProtocol(ctx, newMockCID(t), sess, "ed25519", nextCN(), token, "app", pin)
	}

	t.Run("matching pin", func(t *testing.T) {
		boot, err := bootstrap(t, ca.CAPinPolicy{Pins: [][sha256.Size]byte{mustPin(t, server)}, Require: true})
		if err != nil {
			t.Fatalf("bootstrap with the server's pin: %v", err)
		}
		if string(boot.CACert) != string(server.CACertificate()) {
			t.Fatal("trust anchor is not the pinned CA")
		}
	})
	t.Run("MITM CA", func(t *testing.T) {
		boot, err := bootstrap(t, ca.CAPinPolicy{Pins: [][sha256.Size]byte{mustPin(t, other)}})
		if !errors.Is(err, ca.ErrCAPinMismatch) {
			t.Fatalf("err = %v, want ErrCAPinMismatch", err)
		}
		if boot != nil {
			t.Fatal("a BootstrapInfo was returned for an unpinned CA")
		}
	})
	t.Run("one of several pins", func(t *testing.T) {
		pins := [][sha256.Size]byte{mustPin(t, other), mustPin(t, server)}
		if _, err := bootstrap(t, ca.CAPinPolicy{Pins: pins}); err != nil {
			t.Fatalf("bootstrap with the server's pin second: %v", err)
		}
	})
	t.Run("no pin, trust on first use", func(t *testing.T) {
		boot, err := bootstrap(t, ca.CAPinPolicy{})
		if err != nil {
			t.Fatalf("bootstrap without a pin: %v", err)
		}
		if string(boot.CACert) != string(server.CACertificate()) {
			t.Fatal("trust anchor is not the presented CA")
		}
	})
	t.Run("pin required but none given", func(t *testing.T) {
		token, err := server.GenerateBootstrapToken(time.Minute, "app", "suffix", 10*time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		boot, err := ca.BootstrapProtocol(ctx, newMockCID(t), sess, "ed25519", nextCN(), token, "app", ca.CAPinPolicy{Require: true})
		if !errors.Is(err, ca.ErrCAPinRequired) || boot != nil {
			t.Fatalf("err = %v, want ErrCAPinRequired and no BootstrapInfo", err)
		}
		// Refused before connecting: the single-use token was not sent, so it still works.
		if _, err := ca.BootstrapProtocol(ctx, newMockCID(t), sess, "ed25519", nextCN(), token, "app", ca.CAPinPolicy{}); err != nil {
			t.Fatalf("the token was spent by a refused bootstrap: %v", err)
		}
	})
}

// LoadOrBootstrapAndSave saves nothing when the CA does not match the pin.
func TestLoadOrBootstrapAndSave_PinMismatchSavesNothing(t *testing.T) {
	server, sess := commonSetup(t)
	other := standaloneCA(t, "Real CA")
	token, err := server.GenerateBootstrapToken(time.Minute, "app", "suffix", 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "boot.dat")
	pin := ca.CAPinPolicy{Pins: [][sha256.Size]byte{mustPin(t, other)}}
	boot, _, err := ca.LoadOrBootstrapAndSave(context.Background(), sess, newMockCID(t), path, "pw", token, "node.suffix", "app", pin)
	if !errors.Is(err, ca.ErrCAPinMismatch) || boot != nil {
		t.Fatalf("err = %v, want ErrCAPinMismatch and no BootstrapInfo", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("bootstrap info was saved for an unpinned CA (stat: %v)", err)
	}
}

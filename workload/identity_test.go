package workload

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/ca"
	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
)

// signIdentity is what the control plane does with the key: a certificate and its CA's.
func signIdentity(t *testing.T, pub ed25519.PublicKey, ttl time.Duration) (cert, caCert []byte) {
	t.Helper()
	caPub, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true}
	if caCert, err = x509.CreateCertificate(rand.Reader, root, root, caPub, caKey); err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "x"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(ttl)}
	if cert, err = x509.CreateCertificate(rand.Reader, leaf, root, pub, caKey); err != nil {
		t.Fatal(err)
	}
	return cert, caCert
}

func deliverIdentity(t *testing.T, e *Engine, name string, ttl time.Duration) (cert []byte) {
	t.Helper()
	pub, ended, err := e.NewIdentityKey(context.Background(), Spec{Name: name, Restart: "always"})
	if err != nil || ended {
		t.Fatalf("NewIdentityKey = ended %v, %v", ended, err)
	}
	cert, caCert := signIdentity(t, pub, ttl)
	if err := e.InstallIdentity(name, cert, caCert); err != nil {
		t.Fatal(err)
	}
	return cert
}

func withIdentity() Spec {
	s := nginx()
	s.IdentityDir = "/run/kscale"
	return s
}

// readIdentity reads the identity through the container's mount.
func readIdentity(t *testing.T, f *fakeRuntime) *ca.BootstrapInfo {
	t.Helper()
	m := f.mounts[f.byName("web").Id]
	if len(m) != 1 || m[0].ContainerPath != "/run/kscale" || !m[0].Readonly {
		t.Fatalf("mounts = %+v", m)
	}
	b, err := os.ReadFile(filepath.Join(m[0].HostPath, IdentityFile))
	if err != nil {
		t.Fatal(err)
	}
	boot, err := ca.LoadCertInfo(b)
	if err != nil {
		t.Fatal(err)
	}
	return boot
}

func TestIdentityDeliveredAndReplacedInPlace(t *testing.T) {
	f := newFake()
	var log bytes.Buffer
	path := filepath.Join(t.TempDir(), "record.json")
	e, root := secretFileEngine(t, f, WithRecord(path))
	e.logger = slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	ctx := context.Background()

	// Not created without it, and the reason is reported.
	if err := applySettled(ctx, e, []Spec{withIdentity()}); err == nil || f.byName("web") != nil {
		t.Fatalf("created without its identity (%v)", err)
	}
	st, err := e.List(ctx)
	if err != nil || len(st) != 1 || len(st[0].Problems) != 1 || st[0].Problems[0].Reason != ReasonIdentityMissing {
		t.Fatalf("status = %+v, %v", st, err)
	}

	first := deliverIdentity(t, e, "web", time.Hour)
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	id := f.byName("web").Id
	boot := readIdentity(t, f)
	pub := boot.PrivateKey.Public().(ed25519.PublicKey)
	if leaf, err := x509.ParseCertificate(boot.SelfCert); err != nil || !pub.Equal(leaf.PublicKey) || !bytes.Equal(boot.SelfCert, first) {
		t.Fatalf("the file does not hold the certificate and its key (%v)", err)
	}

	second := deliverIdentity(t, e, "web", time.Hour)
	if err := e.Apply(ctx, []Spec{withIdentity()}); err != nil {
		t.Fatal(err)
	}
	if got := readIdentity(t, f); !bytes.Equal(got.SelfCert, second) || f.byName("web").Id != id {
		t.Fatal("the certificate was not replaced under the running container")
	}

	// The key is nowhere but in the file, in any of the ways these would write it.
	if st, err = e.List(ctx); err != nil {
		t.Fatal(err)
	}
	seed := readIdentity(t, f).PrivateKey.(ed25519.PrivateKey).Seed()
	decimal := strings.Trim(fmt.Sprint(seed[:12]), "[]")
	rec, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for where, text := range map[string]string{"record": string(rec), "log": log.String(), "status": fmt.Sprintf("%+v", st)} {
		if text == "" {
			t.Errorf("no %s to look at", where)
		}
		for _, form := range []string{string(seed), hex.EncodeToString(seed), base64.StdEncoding.EncodeToString(seed[:30]), decimal, strings.ReplaceAll(decimal, " ", ",")} {
			if strings.Contains(text, form) {
				t.Errorf("the key is in the %s", where)
			}
		}
	}

	// Gone with the container.
	if err := e.Apply(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if dirs := secretDirs(t, root); len(dirs) != 0 {
		t.Fatalf("left after the container was removed: %v", dirs)
	}
}

func TestInstallIdentityTakesOnlyItsOwnKey(t *testing.T) {
	e, _ := secretFileEngine(t, newFake())
	pub, _, err := e.NewIdentityKey(context.Background(), withIdentity())
	if err != nil {
		t.Fatal(err)
	}
	cert, caCert := signIdentity(t, pub, time.Hour)
	if err := e.InstallIdentity("api", cert, caCert); err == nil {
		t.Error("installed for a container no key was made for")
	}
	if _, _, err := e.NewIdentityKey(context.Background(), withIdentity()); err != nil { // replaces the first key
		t.Fatal(err)
	}
	if err := e.InstallIdentity("web", cert, caCert); err == nil {
		t.Error("installed a certificate for another key")
	}
	if _, _, err := e.NewIdentityKey(context.Background(), Spec{Name: "../web"}); err == nil {
		t.Error("made a key for a name that is a path")
	}
}

// The identity is taken away while the old container keeps running (its replacement's image
// does not come), and then given back: the container must see the new certificate, so the
// directory it has mounted must still be the one the agent writes to.
func TestIdentityTakenAwayAndGivenBack(t *testing.T) {
	f := newFake()
	e, _ := secretFileEngine(t, f)
	ctx := context.Background()
	deliverIdentity(t, e, "web", time.Hour)
	if err := applySettled(ctx, e, []Spec{withIdentity()}); err != nil {
		t.Fatal(err)
	}
	id := f.byName("web").Id
	dir := f.mounts[id][0].HostPath
	before, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	next := nginx()
	next.Image = "nginx:2"
	f.pullGate = make(chan struct{})
	defer close(f.pullGate)
	if err := e.Apply(ctx, []Spec{next}); err != nil {
		t.Fatal(err)
	}
	if f.byName("web").Id != id {
		t.Fatal("replaced without the image")
	}
	if ents, err := os.ReadDir(dir); err != nil || len(ents) != 0 {
		t.Fatalf("the credential is still there: %v, %v", ents, err)
	}
	cert := deliverIdentity(t, e, "web", time.Hour)
	if err := e.Apply(ctx, []Spec{withIdentity()}); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(dir)
	if err != nil || !os.SameFile(before, after) || f.byName("web").Id != id {
		t.Fatalf("the running container's mount is not the directory written to (%v)", err)
	}
	if !bytes.Equal(readIdentity(t, f).SelfCert, cert) {
		t.Fatal("another certificate")
	}
}

// A container that ran to its end keeps no credential.
func TestIdentityOfEndedContainer(t *testing.T) {
	f := newFake()
	e, root := secretFileEngine(t, f)
	ctx := context.Background()
	spec := withIdentity()
	spec.Restart = "never"
	deliverIdentity(t, e, "web", time.Hour)
	if err := applySettled(ctx, e, []Spec{spec}); err != nil {
		t.Fatal(err)
	}
	if _, ended, err := e.NewIdentityKey(ctx, spec); ended || err != nil {
		t.Fatalf("running: ended %v, %v", ended, err)
	}
	f.byName("web").State = criapi.ContainerState_CONTAINER_EXITED
	next := spec
	next.Image = "nginx:2"
	if _, ended, err := e.NewIdentityKey(ctx, next); ended || err != nil {
		t.Fatalf("another declaration is on its way: ended %v, %v", ended, err)
	}
	if _, ended, err := e.NewIdentityKey(ctx, spec); !ended || err != nil {
		t.Fatalf("exited: ended %v, %v", ended, err)
	}
	if dirs := secretDirs(t, root); len(dirs) != 0 {
		t.Fatalf("left: %v", dirs)
	}
}

func TestValidateIdentity(t *testing.T) {
	for name, tc := range map[string]struct {
		edit func(*Spec)
		ok   bool
	}{
		"plain":            {func(*Spec) {}, true},
		"upper case name":  {func(s *Spec) { s.Name = "Web" }, false},
		"dotted name":      {func(s *Spec) { s.Name = "web.w1" }, false},
		"relative":         {func(s *Spec) { s.IdentityDir = "run/kscale" }, false},
		"under proc":       {func(s *Spec) { s.IdentityDir = "/proc/x" }, false},
		"root":             {func(s *Spec) { s.IdentityDir = "/" }, false},
		"in a volume":      {func(s *Spec) { s.Volumes = []string{"run:/run"} }, false},
		"over a volume":    {func(s *Spec) { s.Volumes = []string{"v:/run/kscale/v"} }, false},
		"with secret file": {func(s *Spec) { s.SecretFiles = []string{"/run/kscale/k=api"} }, false},
		"beside a volume":  {func(s *Spec) { s.Volumes = []string{"v:/run/kscale-data"} }, true},
		"none, any name":   {func(s *Spec) { s.Name, s.IdentityDir = "Web.1", "" }, true},
	} {
		s := withIdentity()
		tc.edit(&s)
		if err := s.Validate(); (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The declaration without an identity hashes as before the field existed; with one, the
// place counts.
func TestSpecHashIdentity(t *testing.T) {
	a, b := withIdentity(), withIdentity()
	b.IdentityDir = "/run/other"
	if h := specHash(nginx()); h != "c4458603a076274d3595873055114d66" { // from before the field
		t.Fatalf("a declaration without an identity hashes as %s: every container would be recreated", h)
	} else if h == specHash(a) || specHash(a) == specHash(b) {
		t.Fatal("identity_dir is not in the hash")
	}
	if _, err := rollbackSpec(&a, nginx()); err == nil {
		t.Fatal("goes back to a container whose identity is revoked")
	}
}

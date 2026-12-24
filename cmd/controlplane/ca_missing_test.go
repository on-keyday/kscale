package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/ca"
)

func pinOf(t *testing.T, c *ca.CA) [sha256.Size]byte {
	t.Helper()
	p, err := ca.ParseCAPin(c.CAInfo().PublicKeyPin)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func entries(t *testing.T, dir string) (names []string) {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range es {
		names = append(names, e.Name())
	}
	return names
}

// ca_state.dat is a link to a volume that is not mounted, or cannot be read: no new CA, and
// nothing is written. It used to be taken for a first start.
func TestSetupCARefusesUnreadableState(t *testing.T) {
	t.Setenv("KSCALE_CA_SECRET", "")
	dir := t.TempDir()
	path := filepath.Join(dir, "ca_state.dat")
	for _, target := range []string{"not-mounted/ca_state.dat", "ca_state.dat"} {
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
		if _, err := setupCA(dir); err == nil {
			t.Errorf("made a CA in place of a link to %s", target)
		}
		if to, err := os.Readlink(path); err != nil || to != target {
			t.Errorf("the link to %s is now %q, %v", target, to, err)
		}
		if got := entries(t, dir); len(got) != 1 {
			t.Errorf("the refused start left %v", got)
		}
		remove(t, dir, "ca_state.dat")
	}
	if err := os.Mkdir(path, 0o700); err != nil { // a read error of another kind, also for root
		t.Fatal(err)
	}
	if _, err := setupCA(dir); err == nil {
		t.Error("made a CA in place of a state that cannot be read")
	}
}

// The state lives on another volume, behind a link: the CA is the same after changes and
// restarts, and the volume has the current state.
func TestSetupCAStateBehindLink(t *testing.T) {
	src := populated(t)
	volume := t.TempDir()
	target := filepath.Join(volume, "ca_state.dat")
	if err := os.Rename(filepath.Join(src.dir, "ca_state.dat"), target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(src.dir, "ca_state.dat")); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	openTestCP(t, src.dir).issue(t, "another.node.test")
	after, err := os.ReadFile(target)
	if err != nil || string(after) == string(before) {
		t.Errorf("the volume still has the old state (%v)", err)
	}
	if got := openTestCP(t, src.dir); pinOf(t, got.ca) != pinOf(t, src.ca) {
		t.Error("another CA")
	}
}

// The state is gone and the storage of a CA in use is not: no new CA. An older state brings
// the CA back.
func TestSetupCARefusesStorageWithoutState(t *testing.T) {
	t.Setenv("KSCALE_CA_SECRET", "")
	dir := t.TempDir()
	c, err := setupCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "ca_state.dat")
	old, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.GenerateBootstrapToken(time.Hour, "admin", ".test", time.Hour); err != nil {
		t.Fatal(err)
	}
	remove(t, dir, "ca_state.dat")
	for range 2 {
		if _, err := setupCA(dir); err == nil || !strings.Contains(err.Error(), "ca_state.dat") {
			t.Errorf("got %v, want an error that names the missing state", err)
		}
		missing(t, dir, "ca_state.dat")
	}
	if err := os.WriteFile(path, old, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := setupCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	if pinOf(t, got) != pinOf(t, c) || got.GetBootstrapTokenCount() != 1 {
		t.Error("not the CA from before")
	}
}

// A first start that stopped between the CA's key pair and its state does not keep the next
// one from making a CA: nothing was issued.
func TestSetupCAAfterInterruptedFirstStart(t *testing.T) {
	t.Setenv("KSCALE_CA_SECRET", "")
	dir := t.TempDir()
	for range 3 {
		if _, err := setupCA(dir); err != nil {
			t.Fatal(err)
		}
		remove(t, dir, "ca_state.dat")
	}
}

// The CA is there and its secret is not, or its records are and their index is not.
func TestSetupCAMakesNoSecretOrIndexForAnExistingCA(t *testing.T) {
	src := populated(t)
	rename(t, src.dir, "ca_secret.key", "elsewhere")
	for _, state := range []bool{true, false} {
		if !state {
			rename(t, src.dir, "ca_state.dat", "state-elsewhere")
		}
		if _, err := setupCA(src.dir); err == nil || !strings.Contains(err.Error(), "ca_secret.key") {
			t.Errorf("with a state %v: got %v, want an error that names the missing secret", state, err)
		}
		missing(t, src.dir, "ca_secret.key")
	}
	rename(t, src.dir, "elsewhere", "ca_secret.key")

	index := filepath.Join(src.dir, "storage", "index.dat")
	if err := os.Rename(index, filepath.Join(src.dir, "index-elsewhere")); err != nil {
		t.Fatal(err)
	}
	if _, err := setupCA(src.dir); err == nil || !strings.Contains(err.Error(), "index.dat") {
		t.Errorf("got %v, want an error that names the missing index", err)
	}
	missing(t, src.dir, "ca_state.dat")
	missing(t, src.dir, "storage/index.dat")

	if err := os.Rename(filepath.Join(src.dir, "index-elsewhere"), index); err != nil {
		t.Fatal(err)
	}
	rename(t, src.dir, "state-elsewhere", "ca_state.dat")
	if got := openTestCP(t, src.dir); pinOf(t, got.ca) != pinOf(t, src.ca) {
		t.Error("another CA")
	}
}

// The index has only the zeros a creation writes first, but the records' files are there. A
// new CA used to be made when ca_state.dat was missing too.
func TestSetupCARefusesBlankIndexOverRecords(t *testing.T) {
	src := populated(t)
	want := entries(t, filepath.Join(src.dir, "storage"))
	if err := os.WriteFile(filepath.Join(src.dir, "storage", "index.dat"), make([]byte, 36), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, state := range []bool{true, false} {
		if !state {
			rename(t, src.dir, "ca_state.dat", "state-elsewhere")
		}
		if _, err := setupCA(src.dir); err == nil || !strings.Contains(err.Error(), "index.dat") {
			t.Errorf("with a state %v: got %v, want an error that names the index", state, err)
		}
	}
	missing(t, src.dir, "ca_state.dat")
	if got := entries(t, filepath.Join(src.dir, "storage")); !slices.Equal(got, want) {
		t.Errorf("have %v, want %v", got, want)
	}
}

// The records of a CA in use need not be a token's: certificates alone count, also when all of
// them are revoked. ca/storage's TestHoldsMoreThanNewCAs has the expired ones.
func TestSetupCARefusesStorageWithOnlyCertificates(t *testing.T) {
	t.Setenv("KSCALE_CA_SECRET", "")
	t.Setenv("KSCALE_DESIRED_SECRET", "")
	for _, revoke := range []bool{false, true} {
		c := openTestCP(t, t.TempDir())
		c.issue(t, "node.test")
		if revoke {
			if err := c.ca.RevokeCertificate("node.test"); err != nil {
				t.Fatal(err)
			}
		}
		remove(t, c.dir, "ca_state.dat")
		if _, err := setupCA(c.dir); err == nil || !strings.Contains(err.Error(), "ca_state.dat") {
			t.Errorf("revoked %v: got %v, want an error that names the missing state", revoke, err)
		}
		missing(t, c.dir, "ca_state.dat")
	}
}

// A start that makes a CA warns, with the pin to set; one that finds the CA says so only while
// no pin is given.
func TestLogCAPin(t *testing.T) {
	t.Setenv("KSCALE_CA_SECRET", "")
	dir := t.TempDir()
	start := func(pins [][sha256.Size]byte) (*ca.CA, string) {
		t.Helper()
		c, made, err := setupCAWith(dir, 0, pins)
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		logCAPin(slog.New(slog.NewTextHandler(&buf, nil)), c, made, len(pins) > 0)
		if !strings.Contains(buf.String(), c.CAInfo().PublicKeyPin) {
			t.Errorf("the pin is not in the log: %s", buf.String())
		}
		return c, buf.String()
	}
	c, log := start(nil)
	if !strings.Contains(log, "level=WARN") || !strings.Contains(log, "--ca-pin") {
		t.Errorf("a new CA: %s", log)
	}
	if _, log = start(nil); strings.Contains(log, "level=WARN") || !strings.Contains(log, "--ca-pin") {
		t.Errorf("without a pin: %s", log)
	}
	if _, log = start([][sha256.Size]byte{pinOf(t, c)}); strings.Contains(log, "--ca-pin") {
		t.Errorf("with the pin: %s", log)
	}
}

func TestSetupCAPin(t *testing.T) {
	t.Setenv("KSCALE_CA_SECRET", "")
	dir, empty, other := t.TempDir(), t.TempDir(), t.TempDir()
	c, err := setupCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := setupCA(other); err != nil {
		t.Fatal(err)
	}
	pins := [][sha256.Size]byte{{1}, pinOf(t, c)}
	if _, _, err := setupCAWith(dir, 0, pins); err != nil {
		t.Errorf("the CA that is named: %v", err)
	}
	if _, _, err := setupCAWith(other, 0, pins); err == nil {
		t.Error("another CA was accepted")
	}
	if _, _, err := setupCAWith(empty, 0, pins); err == nil {
		t.Error("a CA was made though one is expected")
	}
	if got := entries(t, empty); got != nil {
		t.Errorf("the refused start left %v in the empty directory", got)
	}
}

func TestCAPinFlag(t *testing.T) {
	good := "sha256:" + strings.Repeat("ab", sha256.Size)
	for _, v := range []string{"abcd", " ", "#" + good, good} {
		dir := filepath.Join(t.TempDir(), "data")
		err := run(context.Background(), slog.New(slog.DiscardHandler), []string{"--data", dir, "--ca-pin", v})
		if err == nil || !strings.Contains(err.Error(), "--ca-pin") {
			t.Errorf("--ca-pin %q: %v", v, err)
		}
		if _, err := os.Stat(filepath.Join(dir, "ca_state.dat")); err == nil {
			t.Errorf("--ca-pin %q: a CA was made", v)
		}
	}
}

// A CA state that loads but cannot be saved stops the start. It used to show only when the
// first client connected.
func TestStartFailsWhenCAStateCannotBeSaved(t *testing.T) {
	t.Setenv("KSCALE_CA_SECRET", "")
	t.Setenv("KSCALE_DESIRED_SECRET", "")
	dir := t.TempDir()
	if _, err := setupCA(dir); err != nil {
		t.Fatal(err)
	}
	// The name is as long as a file name may be, so the temporary file of a save, whose name
	// is longer, cannot be made. Unlike a read-only directory this also stops root.
	path := filepath.Join(dir, "ca_state.dat")
	target := filepath.Join(t.TempDir(), strings.Repeat("s", 255))
	if err := os.Rename(path, target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	err := run(ctx, slog.New(slog.DiscardHandler), []string{"--data", dir, "--port", "0", "--ws-port", "0"})
	if err == nil || ctx.Err() != nil || !strings.Contains(err.Error(), "no control plane certificate") || !strings.Contains(err.Error(), "failed to save CA state") {
		t.Fatalf("got %v, want the start to fail on the CA state", err)
	}
}

// A start removes the files a cut write left in the storage, but none while it refuses the
// index: beside an older copy of it, the newer records' files look like nobody's.
func TestSetupCARemovesLeftFiles(t *testing.T) {
	t.Setenv("KSCALE_CA_SECRET", "")
	dir := t.TempDir()
	c, err := setupCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	storageDir := filepath.Join(dir, "storage")
	index := filepath.Join(storageDir, "index.dat")
	old, err := os.ReadFile(index)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.GenerateBootstrapToken(time.Minute, "app", ".test", time.Hour); err != nil {
		t.Fatal(err)
	}
	current, err := os.ReadFile(index)
	if err != nil {
		t.Fatal(err)
	}
	want := entries(t, storageDir)
	if err := os.WriteFile(filepath.Join(storageDir, "file_9"), []byte("cut"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(index, old, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := setupCA(dir); err == nil {
		t.Fatal("started with an older index")
	}
	if got := entries(t, storageDir); len(got) != len(want)+1 {
		t.Fatalf("the refused start left %v", got)
	}
	if err := os.WriteFile(index, current, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := setupCA(dir); err != nil {
		t.Fatal(err)
	}
	if got := entries(t, storageDir); !slices.Equal(got, want) {
		t.Fatalf("have %v, want %v", got, want)
	}
}

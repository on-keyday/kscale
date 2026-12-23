package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/on-keyday/kscale/ca"
	castorage "github.com/on-keyday/kscale/ca/storage"
	"github.com/on-keyday/kscale/cpbackup"
	"github.com/on-keyday/kscale/desiredstate"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/service/cplanefile"
)

const (
	testNode     = "node1.workload.dp.system.kscale.local"
	testPassword = "correct-horse-battery"
	testToken    = "api-token-value"
)

// testCP is the persistent part of a control plane, set up as run() sets it up.
type testCP struct {
	dir     string
	ca      *ca.CA
	secret  []byte
	stores  *desiredStores
	desired *desiredstate.Manager
	files   *cplanefile.Store
}

func openTestCP(t *testing.T, dir string) *testCP {
	t.Helper()
	c := &testCP{dir: dir, stores: newDesiredStores()}
	var err error
	if c.ca, err = setupCA(dir); err != nil {
		t.Fatal(err)
	}
	if c.secret, err = loadOrCreateCASecret(dir); err != nil {
		t.Fatal(err)
	}
	keys, err := loadDesiredKeys(dir, c.secret)
	if err != nil {
		t.Fatal(err)
	}
	c.desired = desiredstate.NewManager(filepath.Join(dir, "desired.dat"), keys, slog.New(slog.DiscardHandler))
	c.stores.register(c.desired)
	if err := c.desired.Load(); err != nil {
		t.Fatal(err)
	}
	if c.files, err = cplanefile.NewStore(filepath.Join(dir, "cplane_store"), cplanefile.Options{FlatDir: filepath.Join(dir, "cplane_files")}); err != nil {
		t.Fatal(err)
	}
	return c
}

func (c *testCP) issue(t *testing.T, cn string) *x509.Certificate {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	der, err := c.ca.IssueCertificate(cn, pub, "workload", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func (c *testCP) backup(t *testing.T, to age.Recipient) string {
	t.Helper()
	var buf bytes.Buffer
	if _, err := cpbackup.Write(&buf, cpbackup.Source{CA: c.ca, CASecret: c.secret, Desired: c.desired, Files: c.files}, []age.Recipient{to}); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{testPassword, testToken, testNode, "object v2", hex.EncodeToString(c.secret), string(c.secret)} {
		if bytes.Contains(buf.Bytes(), []byte(s)) {
			t.Fatalf("the archive holds %q in the clear", s)
		}
	}
	p := filepath.Join(t.TempDir(), "cp.age")
	if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func populated(t *testing.T) *testCP {
	t.Helper()
	t.Setenv("KSCALE_CA_SECRET", "")
	t.Setenv("KSCALE_DESIRED_SECRET", "")
	c := openTestCP(t, t.TempDir())
	c.issue(t, testNode)
	ctx := t.Context()
	if _, err := c.stores.routerConfig.Apply(ctx, &pbaccess.ResourceRouterConfigActionApplyArgsDTO{Node: "r1", Hostname: "198.51.100.1", Username: "admin", Password: testPassword}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.stores.dnsConfig.Apply(ctx, &pbaccess.ResourceDnsConfigActionApplyArgsDTO{Name: "default", Port: 53, Domain: "example.com", ApiToken: testToken}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.stores.mtu.Apply(ctx, &pbaccess.ResourceMtuActionApplyArgsDTO{Node: "n1", Mtu: "1400"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.stores.workloadSecret.Apply(ctx, &pbaccess.ResourceWorkloadSecretActionApplyArgsDTO{Name: "api", Value: "s3"}); err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"object v1", "object v2"} {
		if _, err := c.files.Put("prog.o", []byte(v), "admin", cplanefile.PutCondition{}, nil); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

func newIdentity(t *testing.T) (*age.X25519Identity, string) {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "key.txt")
	if err := os.WriteFile(p, []byte(id.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return id, p
}

func restoreCmd(args ...string) (string, error) {
	var out bytes.Buffer
	err := runRestore(slog.New(slog.DiscardHandler), args, strings.NewReader(""), &out)
	return out.String(), err
}

// A backup restored into a new data directory starts a control plane with the same CA,
// desired state (write-only secrets included) and cplane files.
func TestBackupRestoreRoundTrip(t *testing.T) {
	src := populated(t)
	id, key := newIdentity(t)
	archive := src.backup(t, id.Recipient())
	want, err := src.desired.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	// Issued after the backup: the restored CA does not know this certificate.
	lost := src.issue(t, "node2.workload.dp.system.kscale.local")

	dir := filepath.Join(t.TempDir(), "restored")
	out, err := restoreCmd("--archive", archive, "--identity", key, "--data", dir)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if strings.Contains(out, "NOTE") {
		t.Errorf("a store read back differently:\n%s", out)
	}
	if !strings.Contains(out, src.ca.CAInfo().PublicKeyPin) {
		t.Errorf("the report lacks the CA pin:\n%s", out)
	}

	got := openTestCP(t, dir)
	if !bytes.Equal(got.ca.CACertificate(), src.ca.CACertificate()) {
		t.Error("the restored CA is another one")
	}
	cns, err := got.ca.ListCommonNames()
	if err != nil || len(cns) != 1 || cns[0] != testNode {
		t.Errorf("restored certificates: %v, %v", cns, err)
	}
	snap, err := got.desired.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(snap, want) {
		t.Errorf("desired state differs:\n got %s\nwant %s", snap, want)
	}
	if d := got.stores.routerConfig.Desired(); len(d) != 1 || d[0].Password != testPassword {
		t.Errorf("router password not restored: %v", d)
	}
	if d := got.stores.dnsConfig.Desired(); len(d) != 1 || d[0].ApiToken != testToken {
		t.Errorf("dns token not restored: %v", d)
	}
	we, _ := src.files.Stat("prog.o")
	ge, ok := got.files.Stat("prog.o")
	if !ok || ge.Current.Digest != we.Current.Digest || len(ge.History) != 1 || ge.History[0].Digest != we.History[0].Digest {
		t.Errorf("cplane file: %+v, want %+v", ge, we)
	}
	if b, err := got.files.Read("prog.o"); err != nil || string(b) != "object v2" {
		t.Errorf("cplane file content %q, %v", b, err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "cplane_files", "prog.o")); err != nil || string(b) != "object v2" {
		t.Errorf("flat copy %q, %v", b, err)
	}

	// The serial issued after the backup is not issued again, to anyone.
	if n := got.issue(t, "node2.workload.dp.system.kscale.local"); n.SerialNumber.Cmp(lost.SerialNumber) <= 0 {
		t.Errorf("the restored CA issued serial %v, not above %v", n.SerialNumber, lost.SerialNumber)
	}

	// Not over what is there.
	if _, err := restoreCmd("--archive", archive, "--identity", key, "--data", dir); err == nil || !strings.Contains(err.Error(), "not empty") {
		t.Errorf("restore over an existing data directory: %v", err)
	}
}

// Restoring the same backup twice does not issue a serial of the first restore again.
func TestRestoreTwiceSkipsSerials(t *testing.T) {
	src := populated(t)
	id, key := newIdentity(t)
	archive := src.backup(t, id.Recipient())
	var last *big.Int
	for _, name := range []string{"a", "b"} {
		dir := filepath.Join(t.TempDir(), name)
		if _, err := restoreCmd("--archive", archive, "--identity", key, "--data", dir); err != nil {
			t.Fatal(err)
		}
		sn := openTestCP(t, dir).issue(t, "node9.workload.dp.system.kscale.local").SerialNumber
		if last != nil && sn.Cmp(last) <= 0 {
			t.Fatalf("serial %v after %v", sn, last)
		}
		last = sn
	}
}

func TestRestoreCheckLeavesNothing(t *testing.T) {
	src := populated(t)
	id, key := newIdentity(t)
	archive := src.backup(t, id.Recipient())
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	// The check takes the secret from the archive, not from its environment.
	t.Setenv("KSCALE_CA_SECRET", strings.Repeat("ab", 32))
	out, err := restoreCmd("--archive", archive, "--identity", key, "--check")
	if err != nil || !strings.Contains(out, "OK") {
		t.Fatalf("%v\n%s", err, out)
	}
	if left, _ := os.ReadDir(tmp); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
	if strings.Contains(out, testPassword) || strings.Contains(out, testToken) {
		t.Errorf("the report shows a secret:\n%s", out)
	}
}

// With KSCALE_CA_SECRET, the secret is not written beside the data; another secret than
// the backup's is refused, and nothing is left.
func TestRestoreWithSecretFromEnvironment(t *testing.T) {
	src := populated(t)
	id, key := newIdentity(t)
	archive := src.backup(t, id.Recipient())
	parent := t.TempDir()

	t.Setenv("KSCALE_CA_SECRET", strings.Repeat("ab", 32))
	if _, err := restoreCmd("--archive", archive, "--identity", key, "--data", filepath.Join(parent, "x")); err == nil || !strings.Contains(err.Error(), "KSCALE_CA_SECRET") {
		t.Errorf("another secret: %v", err)
	}
	if left, _ := os.ReadDir(parent); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}

	t.Setenv("KSCALE_CA_SECRET", hex.EncodeToString(src.secret))
	dir := filepath.Join(parent, "y")
	if _, err := restoreCmd("--archive", archive, "--identity", key, "--data", dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "ca_secret.key")); !os.IsNotExist(err) {
		t.Errorf("ca_secret.key written: %v", err)
	}
	t.Setenv("KSCALE_DESIRED_SECRET", strings.Repeat("cd", 32))
	openTestCP(t, dir)
}

// A record damaged on the control plane's disk is found by the check.
func TestRestoreCheckFindsDamagedRecord(t *testing.T) {
	src := populated(t)
	id, key := newIdentity(t)
	// file_0 is the CA's key pair, file_1 the node's certificate.
	p := filepath.Join(src.dir, "storage", "file_1")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	b[len(b)-1] ^= 1
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	archive := src.backup(t, id.Recipient())
	if _, err := restoreCmd("--archive", archive, "--identity", key, "--check"); err == nil || !strings.Contains(err.Error(), testNode) {
		t.Fatalf("got %v, want an error naming %s", err, testNode)
	}
	// It does not keep the rest from being restored.
	dir := filepath.Join(t.TempDir(), "restored")
	out, err := restoreCmd("--archive", archive, "--identity", key, "--data", dir)
	if err != nil || !strings.Contains(out, "WARNING") || !strings.Contains(out, testNode) {
		t.Fatalf("%v\n%s", err, out)
	}
	if got := openTestCP(t, dir); len(got.stores.routerConfig.Desired()) != 1 {
		t.Error("the desired state was not restored")
	}
}

// Files someone left beside the storage's own are not backed up, and do not make a backup
// that cannot be restored.
func TestBackupIgnoresForeignStorageFiles(t *testing.T) {
	src := populated(t)
	id, key := newIdentity(t)
	for _, n := range []string{"file_3.bak", "file_007", "file_", "notes"} {
		if err := os.WriteFile(filepath.Join(src.dir, "storage", n), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(src.dir, "storage", "file_1.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "restored")
	if out, err := restoreCmd("--archive", src.backup(t, id.Recipient()), "--identity", key, "--data", dir); err != nil || strings.Contains(out, "WARNING") {
		t.Fatalf("%v\n%s", err, out)
	}
	entries, err := os.ReadDir(filepath.Join(dir, "storage"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if !castorage.IsStorageFile(e.Name()) {
			t.Errorf("%s was restored", e.Name())
		}
	}
}

// A restore that fails leaves an empty data directory as it was, owner and mode included,
// and nothing beside it.
func TestFailedRestoreKeepsEmptyDirectory(t *testing.T) {
	src := populated(t)
	id, key := newIdentity(t)
	_, otherKey := newIdentity(t)
	archive := src.backup(t, id.Recipient())
	b, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	cut := filepath.Join(t.TempDir(), "cut.age")
	if err := os.WriteFile(cut, b[:len(b)-1], 0o600); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct{ archive, key, secret string }{
		"wrong key":    {archive, otherKey, ""},
		"cut off":      {cut, key, ""},
		"other secret": {archive, key, strings.Repeat("ab", 32)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("KSCALE_CA_SECRET", c.secret)
			parent := t.TempDir()
			dir := filepath.Join(parent, "data")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dir, 0o751); err != nil {
				t.Fatal(err)
			}
			before, err := os.Stat(dir)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := restoreCmd("--archive", c.archive, "--identity", c.key, "--data", dir); err == nil {
				t.Fatal("no error")
			}
			after, err := os.Stat(dir)
			if err != nil {
				t.Fatal(err)
			}
			if !os.SameFile(before, after) || after.Mode() != before.Mode() {
				t.Errorf("the directory was replaced: %v, was %v", after.Mode(), before.Mode())
			}
			if left, _ := os.ReadDir(parent); len(left) != 1 {
				t.Errorf("left behind: %v", left)
			}
		})
	}
}

// TestRestoreProcess is not a test: TestSignalRemovesUnpackedFiles runs it as a process of
// its own.
func TestRestoreProcess(t *testing.T) {
	args := os.Getenv("KSCALE_TEST_RESTORE_ARGS")
	if args == "" {
		t.Skip("only run by TestSignalRemovesUnpackedFiles")
	}
	err := runRestore(slog.New(slog.DiscardHandler), strings.Split(args, "\n"), strings.NewReader(""), io.Discard)
	fmt.Fprintln(os.Stderr, "restore:", err)
	os.Exit(7)
}

// Whatever signal ends a check or a restore while cplane files are unpacked in the clear,
// they are removed first.
func TestSignalRemovesUnpackedFiles(t *testing.T) {
	src := populated(t)
	// Larger than the pipe and age's chunks, so that the archive stops in the middle of it.
	if _, err := src.files.Put("big", bytes.Repeat([]byte("plaintext "), 100_000), "", cplanefile.PutCondition{}, nil); err != nil {
		t.Fatal(err)
	}
	id, key := newIdentity(t)
	b, err := os.ReadFile(src.backup(t, id.Recipient()))
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"--check", "--data"} {
		for _, sig := range []syscall.Signal{syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM, syscall.SIGQUIT, syscall.SIGPIPE} {
			t.Run(mode+" "+sig.String(), func(t *testing.T) {
				if signal.Ignored(sig) {
					t.Skip("ignored in this process, and so in the one it starts")
				}
				parent := t.TempDir()
				fifo := filepath.Join(t.TempDir(), "archive")
				if err := syscall.Mkfifo(fifo, 0o600); err != nil {
					t.Fatal(err)
				}
				args := []string{"--archive", fifo, "--identity", key, mode}
				if mode == "--data" {
					args = append(args, filepath.Join(parent, "data"))
				}
				ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
				defer cancel()
				cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRestoreProcess$")
				cmd.Env = append(os.Environ(), "TMPDIR="+parent, "KSCALE_TEST_RESTORE_ARGS="+strings.Join(args, "\n"))
				var stderr bytes.Buffer
				cmd.Stderr = &stderr
				if err := cmd.Start(); err != nil {
					t.Fatal(err)
				}
				done := make(chan error, 1)
				go func() { done <- cmd.Wait() }()
				w, err := os.OpenFile(fifo, os.O_RDWR, 0) // for writing only, it waits for a reader
				if err != nil {
					t.Fatal(err)
				}
				defer w.Close()
				// Half of the archive, and then nothing: the other end has stalled.
				go w.Write(b[:len(b)/2])
				// Until a cplane file is there in the clear. A restore works in a directory
				// whose name starts with a dot.
				for {
					var found []string
					for _, d := range []string{"*", ".*"} {
						m, _ := filepath.Glob(filepath.Join(parent, d, "cplane_store", "blobs", "sha256", "*"))
						found = append(found, m...)
					}
					if len(found) > 0 {
						break
					}
					select {
					case err := <-done:
						t.Fatalf("ended before it unpacked anything: %v: %s", err, stderr.String())
					case <-time.After(5 * time.Millisecond):
					}
				}
				if err := cmd.Process.Signal(sig); err != nil {
					t.Fatal(err)
				}
				err = <-done
				var ee *exec.ExitError
				if !errors.As(err, &ee) || ee.ExitCode() != 7 {
					t.Errorf("ended with %v, not by returning: %s", err, stderr.String())
				}
				if left, _ := os.ReadDir(parent); len(left) != 0 {
					t.Errorf("left behind: %v", left)
				}
			})
		}
	}
}

func TestOtherFileSystem(t *testing.T) {
	if other, err := otherFileSystem("/proc", "/"); err != nil || !other {
		t.Skipf("no /proc to try: %v", err)
	}
	dir := t.TempDir()
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if other, err := otherFileSystem(sub, dir); err != nil || other {
		t.Errorf("a plain directory: %v, %v", other, err)
	}
}

// nohup keeps working.
func TestIgnoredSignalStaysIgnored(t *testing.T) {
	signal.Ignore(syscall.SIGHUP)
	defer signal.Reset(syscall.SIGHUP)
	if s := cleanupSignals(); slices.Contains(s, os.Signal(syscall.SIGHUP)) || !slices.Contains(s, os.Signal(syscall.SIGTERM)) {
		t.Errorf("signals %v", s)
	}
}

// A cplane file version damaged or gone on the control plane's disk is left out of the
// backup, and everything else is in it.
func TestBackupWithoutDamagedBlobs(t *testing.T) {
	for name, damage := range map[string]func(string) error{
		"changed": func(p string) error { return os.WriteFile(p, []byte("object vX"), 0o600) },
		"gone":    os.Remove,
	} {
		t.Run(name, func(t *testing.T) {
			src := populated(t)
			id, key := newIdentity(t)
			old := cplanefile.Digest([]byte("object v1"))
			if err := damage(filepath.Join(src.dir, "cplane_store", cplanefile.SnapshotBlobPath(old))); err != nil {
				t.Fatal(err)
			}
			archive := src.backup(t, id.Recipient())
			if _, err := restoreCmd("--archive", archive, "--identity", key, "--check"); err == nil || !strings.Contains(err.Error(), old) {
				t.Errorf("the check: %v, want an error naming %s", err, old)
			}
			dir := filepath.Join(t.TempDir(), "restored")
			if out, err := restoreCmd("--archive", archive, "--identity", key, "--data", dir); err != nil || !strings.Contains(out, old) {
				t.Fatalf("%v\n%s", err, out)
			}
			if b, err := openTestCP(t, dir).files.Read("prog.o"); err != nil || string(b) != "object v2" {
				t.Errorf("current content %q, %v", b, err)
			}
		})
	}
}

// The data directory may be there already when it is empty, also behind a symlink.
func TestRestoreIntoEmptyDirectory(t *testing.T) {
	src := populated(t)
	id, key := newIdentity(t)
	archive := src.backup(t, id.Recipient())
	parent := t.TempDir()
	for _, d := range []string{"a", "b"} {
		if err := os.Mkdir(filepath.Join(parent, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("b", filepath.Join(parent, "link")); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"a", "link"} {
		if out, err := restoreCmd("--archive", archive, "--identity", key, "--data", filepath.Join(parent, d)); err != nil {
			t.Fatalf("%s: %v\n%s", d, err, out)
		}
	}
	for _, d := range []string{"a", "b"} {
		openTestCP(t, filepath.Join(parent, d))
		if _, err := os.Stat(filepath.Join(parent, d, "desired.dat")); err != nil {
			t.Error(err)
		}
	}
}

// Backups taken while certificates are issued, files replaced and the desired state
// written and saved all restore.
func TestBackupDuringChanges(t *testing.T) {
	src := populated(t)
	id, key := newIdentity(t)
	ctx, cancel := context.WithCancel(t.Context())
	saved := make(chan struct{})
	go func() { defer close(saved); src.desired.Run(ctx, time.Millisecond) }()
	defer func() { cancel(); <-saved }()
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		pub, _, _ := ed25519.GenerateKey(nil)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			cn := "n" + rand.Text() + ".workload.dp.system.kscale.local"
			if _, err := src.ca.IssueCertificate(cn, pub, "workload", time.Hour); err != nil {
				t.Error(err)
				return
			}
			if i%3 == 0 {
				if err := src.ca.RevokeCertificate(cn); err != nil {
					t.Error(err)
				}
			}
			if _, err := src.files.Put("churn", []byte(cn), "", cplanefile.PutCondition{}, nil); err != nil {
				t.Error(err)
			}
			if i%5 == 0 {
				if err := src.files.Delete("churn", nil); err != nil {
					t.Error(err)
				}
			}
			if _, err := src.stores.mtu.Apply(t.Context(), &pbaccess.ResourceMtuActionApplyArgsDTO{Node: cn, Mtu: "1400"}); err != nil {
				t.Error(err)
			}
		}
	}()
	for range 8 {
		if out, err := restoreCmd("--archive", src.backup(t, id.Recipient()), "--identity", key, "--check"); err != nil {
			t.Errorf("%v\n%s", err, out)
		}
	}
	close(stop)
	<-done
}

func TestReadBackupRecipients(t *testing.T) {
	id, keyFile := newIdentity(t)
	p := filepath.Join(t.TempDir(), "recipients")
	if err := os.WriteFile(p, []byte("# offline key\n"+id.Recipient().String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r, err := readBackupRecipients(p); err != nil || len(r) != 1 {
		t.Errorf("%v, %v", r, err)
	}
	// The private key in place of the recipient is refused.
	if _, err := readBackupRecipients(keyFile); err == nil {
		t.Error("an identity file was taken as recipients")
	}
}

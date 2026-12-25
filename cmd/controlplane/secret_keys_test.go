package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	castorage "github.com/on-keyday/kscale/ca/storage"
	"github.com/on-keyday/kscale/desiredstate"
)

// save writes the desired state as the control plane does when it stops.
func (c *testCP) save() {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c.desired.Run(ctx, time.Hour)
}

func (c *testCP) wantPassword(t *testing.T) {
	t.Helper()
	if d := c.stores.routerConfig.Desired(); len(d) != 1 || d[0].Password != testPassword {
		t.Errorf("router password not restored: %v", d)
	}
}

func rename(t *testing.T, dir, from, to string) {
	t.Helper()
	if err := os.Rename(filepath.Join(dir, from), filepath.Join(dir, to)); err != nil {
		t.Fatal(err)
	}
}

func remove(t *testing.T, dir string, names ...string) {
	t.Helper()
	for _, n := range names {
		if err := os.RemoveAll(filepath.Join(dir, n)); err != nil {
			t.Fatal(err)
		}
	}
}

func missing(t *testing.T, dir, name string) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
		t.Errorf("%s is there: %v", name, err)
	}
}

// A new CA, with a new secret, keeps the desired state.
func TestDesiredStateOutlivesCA(t *testing.T) {
	src := populated(t)
	src.save()
	remove(t, src.dir, "ca_secret.key", "ca_state.dat", "storage")
	got := openTestCP(t, src.dir)
	if bytes.Equal(got.secret, src.secret) || got.ca.CAInfo().PublicKeyPin == src.ca.CAInfo().PublicKeyPin {
		t.Fatal("the CA is the same one")
	}
	got.wantPassword(t)
}

// The file of a control plane from before the desired state had its own key gets one, and
// needs the CA secret no longer.
func TestDesiredKeyMigration(t *testing.T) {
	src := populated(t)
	snap, err := src.desired.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(src.dir, "desired.dat")
	remove(t, src.dir, "desired_secret.key")
	if err := castorage.SaveAESEncryptedDataToFile(path, snap, src.secret); err != nil {
		t.Fatal(err)
	}
	mid := openTestCP(t, src.dir)
	mid.wantPassword(t)
	mid.save() // nothing changed
	keys, err := loadDesiredKeys(src.dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, current, err := desiredstate.ReadFile(path, keys); err != nil || !current || !bytes.Equal(got, snap) {
		t.Errorf("current %v, %v: %s", current, err, got)
	}
	openTestCP(t, src.dir).wantPassword(t)
}

// The CA was replaced while the desired state was still under its secret: the control plane
// says so and makes no key; the earlier secret, given as an old key, opens it beside the new
// CA.
func TestDesiredStateUnderReplacedCASecret(t *testing.T) {
	src := populated(t)
	snap, err := src.desired.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	remove(t, src.dir, "desired_secret.key", "ca_state.dat", "storage")
	rename(t, src.dir, "ca_secret.key", "set-aside")
	path := filepath.Join(src.dir, "desired.dat")
	if err := castorage.SaveAESEncryptedDataToFile(path, snap, src.secret); err != nil {
		t.Fatal(err)
	}
	other := bytes.Repeat([]byte{9}, 32)
	if _, err := loadDesiredKeys(src.dir, other); !errors.Is(err, desiredstate.ErrDamaged) || !strings.Contains(err.Error(), "CA secret") {
		t.Errorf("got %v, want an error that names the CA secret", err)
	}
	missing(t, src.dir, desiredKeyFile)
	rename(t, src.dir, "set-aside", "desired_secret.key.old")
	got := openTestCP(t, src.dir)
	got.wantPassword(t)
	got.save()
	remove(t, src.dir, "desired_secret.key.old")
	openTestCP(t, src.dir).wantPassword(t)
}

// Without its key, the desired state is refused by the key's id, and no new key is made.
func TestDesiredKeyMissing(t *testing.T) {
	src := populated(t)
	src.save()
	b, err := os.ReadFile(filepath.Join(src.dir, "desired_secret.key"))
	if err != nil {
		t.Fatal(err)
	}
	rename(t, src.dir, "desired_secret.key", "elsewhere")
	for range 2 {
		if _, err := loadDesiredKeys(src.dir, src.secret); !errors.Is(err, desiredstate.ErrWrongKey) || !strings.Contains(err.Error(), desiredstate.KeyID(b)) {
			t.Errorf("got %v, want ErrWrongKey with the id %s", err, desiredstate.KeyID(b))
		}
		missing(t, src.dir, "desired_secret.key")
	}
	rename(t, src.dir, "elsewhere", "desired_secret.key")
	openTestCP(t, src.dir).wantPassword(t)
}

// The key set aside as desired_secret.key.old is replaced by a new one, and can go after
// the first save; so can the file once the key comes from the environment.
func TestDesiredKeyRotation(t *testing.T) {
	src := populated(t)
	src.save()
	before, err := os.ReadFile(filepath.Join(src.dir, "desired_secret.key"))
	if err != nil {
		t.Fatal(err)
	}
	rename(t, src.dir, "desired_secret.key", "desired_secret.key.old")
	next := openTestCP(t, src.dir)
	next.wantPassword(t)
	next.save()
	remove(t, src.dir, "desired_secret.key.old")
	if after, err := os.ReadFile(filepath.Join(src.dir, "desired_secret.key")); err != nil || bytes.Equal(before, after) {
		t.Errorf("the key is the same one, or gone: %v", err)
	}
	openTestCP(t, src.dir).wantPassword(t)

	t.Setenv("KSCALE_DESIRED_SECRET", strings.Repeat("cd", 32))
	env := openTestCP(t, src.dir)
	env.wantPassword(t)
	env.save()
	remove(t, src.dir, "desired_secret.key")
	openTestCP(t, src.dir).wantPassword(t)
	missing(t, src.dir, "desired_secret.key")
}

// Whoever keeps the CA secret off the data disk does not get a key written to it.
func TestDesiredKeyNotWrittenBesideCASecretFromEnvironment(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("KSCALE_CA_SECRET", strings.Repeat("ab", 32))
	t.Setenv("KSCALE_DESIRED_SECRET", "")
	if _, err := loadDesiredKeys(dir, nil); err == nil || !strings.Contains(err.Error(), "KSCALE_DESIRED_SECRET") {
		t.Errorf("got %v", err)
	}
	missing(t, dir, "desired_secret.key")
	if err := os.WriteFile(filepath.Join(dir, "desired_secret.key"), bytes.Repeat([]byte{1}, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadDesiredKeys(dir, nil); err != nil {
		t.Errorf("a key the operator put there: %v", err)
	}
}

// A file with no header -- from before the desired state had its own key, or cut off before
// the magic -- names no key, so Keys.Check says nothing is missing and only the environment
// stands between it and a key nobody asked for. Whoever keeps the CA secret in
// $KSCALE_CA_SECRET does not get one written beside the file, and the file is left as is.
func TestDesiredKeyNotMadeForAFileWithoutHeader(t *testing.T) {
	src := populated(t)
	snap, err := src.desired.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(src.dir, "desired.dat")
	remove(t, src.dir, "desired_secret.key", "ca_secret.key")
	if err := castorage.SaveAESEncryptedDataToFile(path, snap, src.secret); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := (desiredstate.Keys{}).Check(path); err != nil {
		t.Fatalf("the file says which key it needs: %v", err)
	}
	t.Setenv("KSCALE_CA_SECRET", hex.EncodeToString(src.secret))
	t.Setenv("KSCALE_DESIRED_SECRET", "")
	caSecret, err := loadOrCreateCASecret(src.dir)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(caSecret, src.secret) {
		t.Fatalf("the CA secret is not the one the environment gave: %v", err)
	}
	if _, err := loadDesiredKeys(src.dir, caSecret); err == nil || !strings.Contains(err.Error(), "KSCALE_DESIRED_SECRET") {
		t.Errorf("got %v, want an error that names KSCALE_DESIRED_SECRET", err)
	}
	missing(t, src.dir, "desired_secret.key")
	missing(t, src.dir, "ca_secret.key")
	if b, err := os.ReadFile(path); err != nil || !bytes.Equal(b, before) {
		t.Errorf("desired.dat changed: %v, %q", err, b)
	}
}

// A file cut off before its header -- the first 8 bytes are the magic that says there is one
// -- names no key, so Keys.Check is silent about it too. It is not the file of a control
// plane from before the desired state had its own key either: the CA secret does not open
// it. Reading it before the key is made says the file is damaged, and no key is made for it.
func TestDesiredKeyNotMadeForAFileCutOffBeforeItsHeader(t *testing.T) {
	src := populated(t)
	src.save() // under its own key, and the header that names it
	path := filepath.Join(src.dir, "desired.dat")
	full, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	cut := full[len("KSDESIRE"):]
	if err := os.WriteFile(path, cut, 0o600); err != nil {
		t.Fatal(err)
	}
	remove(t, src.dir, "desired_secret.key")
	if err := (desiredstate.Keys{}).Check(path); err != nil {
		t.Fatalf("the file says which key it needs: %v", err)
	}
	if _, err := loadDesiredKeys(src.dir, src.secret); !errors.Is(err, desiredstate.ErrDamaged) || !strings.Contains(err.Error(), "no key was made") {
		t.Errorf("got %v, want ErrDamaged, and the error to say that no key was made", err)
	}
	missing(t, src.dir, "desired_secret.key")
	if b, err := os.ReadFile(path); err != nil || !bytes.Equal(b, cut) {
		t.Errorf("desired.dat changed: %v, %q", err, b)
	}
}

// A control plane that stops after making the key and before its first save loses neither
// the key nor what the file holds under the CA secret: the key is on disk before the process
// that made it ends, and the next start reads that one, not another.
func TestDesiredKeyOutlivesAStartThatNeverSaved(t *testing.T) {
	src := populated(t)
	snap, err := src.desired.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(src.dir, "desired.dat")
	remove(t, src.dir, "desired_secret.key")
	if err := castorage.SaveAESEncryptedDataToFile(path, snap, src.secret); err != nil {
		t.Fatal(err)
	}
	keys, err := loadDesiredKeys(src.dir, src.secret)
	if err != nil {
		t.Fatal(err)
	}
	made, err := os.ReadFile(filepath.Join(src.dir, desiredKeyFile))
	if err != nil || !bytes.Equal(made, keys.Current.Secret) {
		t.Fatalf("the key it made is not the one on disk: %v", err)
	}
	openTestCP(t, src.dir).wantPassword(t)
	if b, err := os.ReadFile(filepath.Join(src.dir, desiredKeyFile)); err != nil || !bytes.Equal(b, made) {
		t.Errorf("the next start made another key: %v", err)
	}
}

// The key is written with a strict save: when the directory fsync after the rename fails,
// loadDesiredKeys reports it (ErrDirSyncAfterRename) and returns no current key, so the
// start does not run on a key whose durability is in doubt. The key it renamed into place
// is still on disk, and the next start -- with the disk usable again -- reads that same
// key rather than making another.
func TestDesiredKeySaveWithFailedDirSync(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("KSCALE_CA_SECRET", "")
	t.Setenv("KSCALE_DESIRED_SECRET", "")
	path := filepath.Join(dir, desiredKeyFile)

	prev := castorage.SetSyncDirForTest(func(d *os.File) error { return errors.New("sync directory: input/output error") })
	t.Cleanup(func() { castorage.SetSyncDirForTest(prev) })
	keys, err := loadDesiredKeys(dir, nil)
	castorage.SetSyncDirForTest(prev)
	if !errors.Is(err, castorage.ErrDirSyncAfterRename) {
		t.Fatalf("loadDesiredKeys whose key save could not sync the directory = %v, want the failed directory sync reported", err)
	}
	if keys.Current.Secret != nil {
		t.Errorf("the load returned the current key %v though its save failed", keys.Current)
	}
	made, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("the key was not renamed into place before the sync failed: %v", err)
	}
	keys, err = loadDesiredKeys(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(keys.Current.Secret, made) {
		t.Errorf("the next start returned %v, want the key left on disk: %s", keys.Current, hex.EncodeToString(made))
	}
}

// A secret file that cannot be read, or has another length, is not replaced.
func TestSecretIsNotReplaced(t *testing.T) {
	t.Setenv("KSCALE_CA_SECRET", "")
	t.Setenv("KSCALE_DESIRED_SECRET", "")
	for _, name := range []string{"ca_secret.key", "desired_secret.key", "desired_secret.key.old"} {
		load := func(dir string) error {
			if name == "ca_secret.key" {
				_, err := loadOrCreateCASecret(dir)
				return err
			}
			_, err := loadDesiredKeys(dir, nil)
			return err
		}
		// Reading a symlink to itself, or to a place that is not mounted, fails also as
		// root, and a rename would replace the link.
		for _, target := range []string{name, "not-mounted/key"} {
			dir := t.TempDir()
			p := filepath.Join(dir, name)
			if err := os.Symlink(target, p); err != nil {
				t.Fatal(err)
			}
			if err := load(dir); err == nil {
				t.Errorf("%s -> %s: no error", name, target)
			}
			if to, err := os.Readlink(p); err != nil || to != target {
				t.Errorf("%s -> %s: replaced: %v", name, target, err)
			}
		}

		dir := t.TempDir()
		p := filepath.Join(dir, name)
		short := bytes.Repeat([]byte{5}, 31)
		if err := os.WriteFile(p, short, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := load(dir); err == nil {
			t.Errorf("%s: 31 bytes: no error", name)
		}
		if b, err := os.ReadFile(p); err != nil || !bytes.Equal(b, short) {
			t.Errorf("%s: 31 bytes: replaced: %v", name, err)
		}
	}
}

func TestDesiredSecretFromEnvironmentRefused(t *testing.T) {
	ca := bytes.Repeat([]byte{0xab}, 32)
	for value, want := range map[string]string{
		"zz":                     "not hexadecimal",
		"abcd":                   "32 bytes",
		strings.Repeat("c", 63):  "got 63 chars",
		strings.Repeat("ab", 32): "a key of its own",
	} {
		t.Setenv("KSCALE_DESIRED_SECRET", value)
		if _, err := loadDesiredKeys(t.TempDir(), ca); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", value, err, want)
		}
	}
}

// A backup needs only its age identity: neither key of the control plane it is from. What
// it holds is what a control plane from before the desired state had its own key reads.
func TestRestoreWithoutDesiredKey(t *testing.T) {
	src := populated(t)
	src.save()
	id, key := newIdentity(t)
	archive := src.backup(t, id.Recipient())
	remove(t, src.dir, "ca_secret.key", "desired_secret.key")
	dir := filepath.Join(t.TempDir(), "restored")
	if out, err := restoreCmd("--archive", archive, "--identity", key, "--data", dir); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if _, err := castorage.LoadAESEncryptedDataFromFile(filepath.Join(dir, "desired.dat"), src.secret); err != nil {
		t.Errorf("an older control plane does not read it: %v", err)
	}
	got := openTestCP(t, dir)
	got.wantPassword(t)
	got.save()
	if _, err := castorage.LoadAESEncryptedDataFromFile(filepath.Join(dir, "desired.dat"), src.secret); err == nil {
		t.Error("still under the CA secret after the first save")
	}
	openTestCP(t, dir).wantPassword(t)
}

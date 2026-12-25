package storage

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func symlink(t *testing.T, target, path string) {
	t.Helper()
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
}

func wantLink(t *testing.T, path, target string) {
	t.Helper()
	if to, err := os.Readlink(path); err != nil || to != target {
		t.Errorf("%s is no longer a link to %s: %q, %v", path, target, to, err)
	}
}

func names(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		if e.Name() != indexTempName { // the index's reserve, which every storage has
			out = append(out, e.Name())
		}
	}
	return out
}

func TestNotThere(t *testing.T) {
	dir := t.TempDir()
	link, loop := filepath.Join(dir, "link"), filepath.Join(dir, "loop")
	symlink(t, "volume/file", link)
	symlink(t, "loop", loop)
	read := func(path string) error {
		_, err := os.ReadFile(path)
		return NotThere(path, err)
	}
	if err := read(filepath.Join(dir, "absent")); err != nil {
		t.Errorf("an absent file: %v", err)
	}
	for _, p := range []string{link, loop, dir} {
		if err := read(p); err == nil {
			t.Errorf("%s was taken for a file that is not there", p)
		}
	}
	if err := NotThere(filepath.Join(dir, "absent"), fs.ErrPermission); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("a failure other than no such file: %v", err)
	}
}

// A file that another process saves between the read and the look at the path is read, also
// behind a link; one that keeps disappearing ends in an error.
func TestReadIfThere(t *testing.T) {
	dir := t.TempDir()
	path, link := filepath.Join(dir, "file"), filepath.Join(dir, "link")
	symlink(t, "file", link)
	if b, found, err := ReadIfThere(path, os.ReadFile); b != nil || found || err != nil {
		t.Errorf("an absent file: %q, %v, %v", b, found, err)
	}
	if _, found, err := ReadIfThere(link, os.ReadFile); found || err == nil {
		t.Errorf("a link that leads nowhere: %v, %v", found, err)
	}
	if _, found, err := ReadIfThere(dir, os.ReadFile); found || err == nil {
		t.Errorf("a directory: %v, %v", found, err)
	}
	for _, p := range []string{path, link} {
		reads := 0
		b, found, err := ReadIfThere(p, func(p string) ([]byte, error) {
			b, err := os.ReadFile(p)
			if reads++; reads == 1 {
				if err := SaveFile(path, []byte("saved")); err != nil {
					t.Fatal(err)
				}
			}
			return b, err
		})
		if string(b) != "saved" || !found || err != nil || reads != 2 {
			t.Errorf("%s saved meanwhile: %q, %v, %v after %d reads", p, b, found, err, reads)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	if err := SaveFile(path, nil); err != nil {
		t.Fatal(err)
	}
	if _, found, err := ReadIfThere(path, func(string) ([]byte, error) { return nil, fs.ErrNotExist }); found || !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a file that is never read: %v, %v", found, err)
	}
}

// A save through a link, relative and through a second link here, writes the file it leads
// to. It used to replace the link, and the volume behind it kept the old content.
func TestSaveThroughLink(t *testing.T) {
	dir, volume := t.TempDir(), t.TempDir()
	symlink(t, volume, filepath.Join(dir, "volume"))
	path, target := filepath.Join(dir, "ca_state.dat"), filepath.Join(volume, "state")
	symlink(t, "volume/state", path)
	if err := os.WriteFile(target, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	// What a save cut off by a crash leaves is beside the target, where the load sweeps it.
	if err := os.WriteFile(filepath.Join(volume, ".state.tmp-1"), []byte("cut"), 0o600); err != nil {
		t.Fatal(err)
	}
	var synced string
	defer SetSyncDirForTest(SetSyncDirForTest(func(d *os.File) error { synced = d.Name(); return d.Sync() }))
	if err := SaveFile(path, []byte("new")); err != nil {
		t.Fatal(err)
	}
	wantLink(t, path, "volume/state")
	if b, err := os.ReadFile(target); err != nil || string(b) != "new" {
		t.Errorf("the file behind the link has %q, %v", b, err)
	}
	if want, _ := filepath.EvalSymlinks(volume); synced != want {
		t.Errorf("synced the directory %s, want %s", synced, want)
	}
	if b, err := ReadFile(path); err != nil || string(b) != "new" {
		t.Errorf("read back %q, %v", b, err)
	}
	if got := names(t, volume); len(got) != 1 {
		t.Errorf("the volume holds %v, want only the file", got)
	}
}

func TestSaveRefusesADanglingLink(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ca_state.dat")
	symlink(t, "not-mounted/ca_state.dat", path)
	if err := SaveFile(path, []byte("new")); err == nil {
		t.Error("saved over a link that leads nowhere")
	}
	if err := SaveCAStateEncryptedDataToFile(path, []byte("new"), testKey()); err == nil {
		t.Error("saved a CA state over a link that leads nowhere")
	}
	wantLink(t, path, "not-mounted/ca_state.dat")
	if got := names(t, dir); len(got) != 1 {
		t.Errorf("the refused saves left %v", got)
	}
}

func TestHoldsMoreThanNewCAs(t *testing.T) {
	dir, now := t.TempDir(), time.Now()
	valid := ValidityInfo{NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	var st CertificateStorage
	reopen := func(want bool, when string) {
		t.Helper()
		if st != nil {
			st.Close()
		}
		var err error
		if st, err = NewDirStorage(dir, time.Now, testKey()); err != nil {
			t.Fatal(err)
		}
		if got, err := HoldsMoreThanNewCAs(st); err != nil || got != want {
			t.Errorf("%s: %v, %v, want %v", when, got, err, want)
		}
	}
	reopen(false, "empty")
	var id ManagerID
	for i := range 2 { // two creations that stopped before the CA state was saved
		id = NewManagerID([16]byte{byte(i + 1)})
		if err := st.SaveKeyPair(id, "root", MustNewSerialNumber(1), valid, []byte("key"), []byte("cert")); err != nil {
			t.Fatal(err)
		}
		reopen(false, "only new CAs")
	}
	if err := st.SaveCertificate(id, "node", MustNewSerialNumber(2), valid, []byte("cert")); err != nil {
		t.Fatal(err)
	}
	reopen(true, "a certificate")
	if err := st.DeleteCertificate(id, "node"); err != nil {
		t.Fatal(err)
	}
	reopen(true, "a revoked certificate")
	st.Close()

	st, dir = nil, t.TempDir()
	reopen(false, "empty")
	if err := st.SaveKeyPair(id, "root", MustNewSerialNumber(1), valid, []byte("key"), []byte("cert")); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveBlob(id, "token", valid, []byte("token")); err != nil {
		t.Fatal(err)
	}
	reopen(true, "a token")
	st.Close()

	// The load drops an expired certificate, and it counts all the same.
	st, dir = nil, t.TempDir()
	reopen(false, "empty")
	if err := st.SaveKeyPair(id, "root", MustNewSerialNumber(1), valid, []byte("key"), []byte("cert")); err != nil {
		t.Fatal(err)
	}
	expired := ValidityInfo{NotBefore: now.Add(-time.Hour), NotAfter: now.Add(-time.Minute)}
	if err := st.SaveCertificate(id, "node", MustNewSerialNumber(2), expired, []byte("cert")); err != nil {
		t.Fatal(err)
	}
	reopen(true, "an expired certificate")
	if _, err := st.LoadCertificate(id, "node"); !errors.Is(err, ErrNotExist) {
		t.Errorf("the expired certificate was loaded (%v), so this tested a live one", err)
	}
	st.Close()
}

package desiredstate

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	castorage "github.com/on-keyday/kscale/ca/storage"
)

func testKey(b byte, source string) Key {
	return Key{Secret: bytes.Repeat([]byte{b}, 32), Source: source}
}

func wantOnly(t *testing.T, err, want error) {
	t.Helper()
	for _, e := range []error{ErrWrongKey, ErrDamaged, ErrUnknownFileVersion} {
		if errors.Is(err, e) != (e == want) {
			t.Errorf("err = %v: is %q = %v", err, e, errors.Is(err, e))
		}
	}
}

func write(t *testing.T, b []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "desired.dat")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// wantLink checks that path is still the link it was made to be. A save that went through in
// place of the link would make it a plain file.
func wantLink(t *testing.T, path, target string) {
	t.Helper()
	to, err := os.Readlink(path)
	if err != nil || to != target {
		t.Errorf("%s is no longer a link to %s: %q, %v", path, target, to, err)
	}
}

// sealed returns a file with content under key.
func sealed(t *testing.T, content string, key Key) []byte {
	t.Helper()
	p := filepath.Join(t.TempDir(), "f")
	if err := writeFile(p, []byte(content), key.Secret); err != nil {
		t.Fatal(err)
	}
	return readFile(t, p)
}

// A file without a header, under the CA secret, is loaded, and written with a header under
// the current key by the first save though nothing changed; the next start needs no CA secret.
func TestLoadFileWithoutHeader(t *testing.T) {
	ca, cur := testKey(1, "ca"), testKey(2, "current")
	p := filepath.Join(t.TempDir(), "desired.dat")
	if err := castorage.SaveAESEncryptedDataToFile(p, []byte(`{"$format":1,"r":{"a":"1"}}`), ca.Secret); err != nil {
		t.Fatal(err)
	}
	for _, keys := range []Keys{{Current: cur, CASecret: ca.Secret}, {Current: cur}} {
		s := &fakeStore{}
		m := NewManager(p, keys, discardLogger())
		m.Register("r", s)
		if err := m.Load(); err != nil {
			t.Fatal(err)
		}
		if s.data["a"] != "1" {
			t.Fatalf("restored %v", s.data)
		}
		before := readFile(t, p)
		if err := m.save(); err != nil {
			t.Fatal(err)
		}
		if first := len(keys.CASecret) > 0; bytes.Equal(before, readFile(t, p)) == first {
			t.Errorf("rewritten by the first save: %v, by the one after a restart: %v", first, !first)
		}
		if err := m.save(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestReadFileErrors(t *testing.T) {
	a, b, c := testKey(1, "a"), testKey(2, "b"), testKey(3, "c")
	good := sealed(t, "state", a)
	if got, current, err := ReadFile(write(t, good), Keys{Current: a}); err != nil || !current || string(got) != "state" {
		t.Fatalf("%q, %v, %v", got, current, err)
	}
	if got, current, err := ReadFile(write(t, good), Keys{Current: b, Old: []Key{c, a}}); err != nil || current || string(got) != "state" {
		t.Fatalf("an old key: %q, %v, %v", got, current, err)
	}

	_, _, err := ReadFile(write(t, good), Keys{Current: b, Old: []Key{c}, CASecret: a.Secret})
	wantOnly(t, err, ErrWrongKey)
	for _, want := range []string{KeyID(a.Secret), b.String(), c.String()} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%q lacks %s", err, want)
		}
	}

	h, _, err := parseHeader(good)
	if err != nil {
		t.Fatal(err)
	}
	h.Version++
	h.Sum = headerSum(h)
	_, _, err = ReadFile(write(t, h.MustAppend(nil)), Keys{Current: a})
	wantOnly(t, err, ErrUnknownFileVersion)

	_, _, err = ReadFile(write(t, good[:40]), Keys{Current: a})
	wantOnly(t, err, ErrDamaged)
	old, err := castorage.EncryptAESGCM([]byte("state"), a.Secret)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = ReadFile(write(t, old), Keys{Current: a, CASecret: b.Secret})
	wantOnly(t, err, ErrDamaged)
	if !strings.Contains(err.Error(), "CA secret") {
		t.Errorf("%q does not name the CA secret", err)
	}
	_, _, err = ReadFile(write(t, old), Keys{Old: []Key{c}, CASecret: b.Secret})
	wantOnly(t, err, ErrDamaged)
	if !strings.Contains(err.Error(), c.String()) {
		t.Errorf("%q does not name the old key it tried", err)
	}
}

// The operator deletes the old key on this message: it comes after the file is written
// with the current key, not when that failed, and again at a start that finds it done.
func TestCurrentKeyIsLogged(t *testing.T) {
	old, cur := testKey(1, "old"), testKey(2, "current")
	p := write(t, sealed(t, `{"$format":1,"r":{"a":"1"}}`, old))
	start := func(keys Keys) (*Manager, func() int) {
		t.Helper()
		var log bytes.Buffer
		m := NewManager(p, keys, slog.New(slog.NewTextHandler(&log, nil)))
		m.Register("r", &fakeStore{})
		if err := m.Load(); err != nil {
			t.Fatal(err)
		}
		return m, func() int {
			return strings.Count(log.String(), "the desired state is encrypted with the current key")
		}
	}
	m, logged := start(Keys{Current: cur, Old: []Key{old}})
	m.writeFile = func(string, []byte, []byte) error { return errors.New("disk full") }
	if err := m.save(); err == nil || logged() != 0 {
		t.Fatalf("failed save: %v, logged %d times", err, logged())
	}
	m.writeFile = writeFile
	for range 2 {
		if err := m.save(); err != nil || logged() != 1 {
			t.Fatalf("save: %v, logged %d times", err, logged())
		}
	}
	if _, logged := start(Keys{Current: cur, Old: []Key{old}}); logged() != 1 {
		t.Errorf("start with the old key still there: logged %d times", logged())
	}
	if _, logged := start(Keys{Current: cur}); logged() != 0 {
		t.Errorf("start without an old key: logged %d times", logged())
	}
}

// Whatever byte is changed, and wherever the file is cut, it is damaged: never a wrong key.
func TestReadFileDamaged(t *testing.T) {
	key := testKey(1, "a")
	keys := Keys{Current: key, CASecret: testKey(2, "ca").Secret}
	good := sealed(t, "state", key)
	for i := range good {
		b := bytes.Clone(good)
		b[i] ^= 1
		_, _, err := ReadFile(write(t, b), keys)
		wantOnly(t, err, ErrDamaged)
		_, _, err = ReadFile(write(t, good[:i]), keys)
		wantOnly(t, err, ErrDamaged)
	}
}

// A file the control plane cannot read is left byte for byte as it was: Load says which of
// the three it is, and writes nothing over it.
func TestLoadLeavesAFileItCannotRead(t *testing.T) {
	a, b, ca := testKey(1, "a"), testKey(2, "b"), testKey(3, "ca")
	good := sealed(t, `{"$format":1,"r":{"a":"1"}}`, a)
	newer, _, err := parseHeader(good)
	if err != nil {
		t.Fatal(err)
	}
	newer.Version++
	newer.Sum = headerSum(newer)
	for _, tc := range []struct {
		name string
		file []byte
		keys Keys
		want error
	}{
		{"the key it names is not here", good, Keys{Current: b, CASecret: ca.Secret}, ErrWrongKey},
		{"it is cut off", good[:40], Keys{Current: a, CASecret: ca.Secret}, ErrDamaged},
		{"a newer version wrote it", newer.MustAppend(nil), Keys{Current: a, CASecret: ca.Secret}, ErrUnknownFileVersion},
	} {
		p := write(t, tc.file)
		m := NewManager(p, tc.keys, discardLogger())
		m.Register("r", &fakeStore{})
		err := m.Load()
		if err == nil {
			t.Errorf("%s: Load: no error", tc.name)
			continue
		}
		wantOnly(t, err, tc.want)
		if got := readFile(t, p); !bytes.Equal(got, tc.file) {
			t.Errorf("%s: the file changed: %q", tc.name, got)
		}
	}
}

// The header is authenticated with the content, not only covered by its checksum.
func TestHeaderIsAuthenticated(t *testing.T) {
	key := testKey(1, "a")
	good := sealed(t, "state", key)
	_, content, err := parseHeader(good)
	if err != nil {
		t.Fatal(err)
	}
	header := good[:len(good)-len(content)]
	aead, err := newAEAD(key.Secret)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := aead.Open(nil, nil, content, header); err != nil || string(got) != "state" {
		t.Fatalf("%q, %v", got, err)
	}
	for i := range header {
		h := bytes.Clone(header)
		h[i] ^= 1
		if _, err := aead.Open(nil, nil, content, h); err == nil {
			t.Errorf("opens with byte %d of the header changed", i)
		}
	}
}

func TestKeysCheck(t *testing.T) {
	a, b := testKey(1, "a"), testKey(2, "b")
	p := write(t, sealed(t, "state", a))
	if err := (Keys{Old: []Key{a}}).Check(p); err != nil {
		t.Error(err)
	}
	wantOnly(t, Keys{Current: b}.Check(p), ErrWrongKey)
	wantOnly(t, Keys{}.Check(p), ErrWrongKey)
	if err := (Keys{}).Check(p + ".absent"); err != nil {
		t.Error(err)
	}
	if err := (Keys{}).Check(write(t, []byte("no header"))); err != nil {
		t.Error(err)
	}
}

// A link to a place that is not there is not a file that is not there. Check says so, and the
// link is left for whatever belongs behind it; a save that treated the link as "no file" would
// make it a plain file and leave what it points at out of reach. cmd/controlplane checks its
// key files the same way (secret_keys.go's secretFromFile).
func TestKeysCheckRefusesADanglingLink(t *testing.T) {
	for _, target := range []string{"not-mounted/desired.dat", "desired.dat"} { // behind a mount that is not there, or itself
		dir := t.TempDir()
		p := filepath.Join(dir, "desired.dat")
		if err := os.Symlink(target, p); err != nil {
			t.Fatal(err)
		}
		err := Keys{Current: testKey(1, "current"), CASecret: testKey(2, "ca").Secret}.Check(p)
		if err == nil {
			t.Errorf("%s -> %s: no error: the control plane would take it for an absent file", p, target)
			continue
		}
		t.Logf("%s -> %s: %v", p, target, err)
		wantOnly(t, err, nil) // it is not that the key or the file is wrong
		wantLink(t, p, target)
	}
}

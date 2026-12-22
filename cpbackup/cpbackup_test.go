package cpbackup

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"filippo.io/age"
)

func part(name, body string) content {
	sum := sha256.Sum256([]byte(body))
	return content{File{Path: name, Size: int64(len(body)), SHA256: hex.EncodeToString(sum[:])},
		func() io.Reader { return bytes.NewReader([]byte(body)) }}
}

func testParts() []content {
	return []content{
		part(SecretPath, string(bytes.Repeat([]byte{7}, 32))),
		part(StatePath, "state"), part(StorageDir+"/index.dat", "index"), part(StorageDir+"/file_0", "key"),
		part(DesiredPath, "desired"), part(StoreDir+"/index.json", "{}"),
	}
}

func seal(t *testing.T, id *age.X25519Identity, format int, parts []content) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := writeArchive(&buf, &Manifest{Format: format, CreatedAt: time.Now()}, parts, []age.Recipient{id.Recipient()}); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func identity(t *testing.T) *age.X25519Identity {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func extract(t *testing.T, b []byte, id age.Identity) error {
	t.Helper()
	_, _, err := Extract(bytes.NewReader(b), []age.Identity{id}, t.TempDir())
	return err
}

// Each cause has its own error, and only its own.
func TestExtractErrors(t *testing.T) {
	id := identity(t)
	good := seal(t, id, FormatVersion, testParts())
	if err := extract(t, good, id); err != nil {
		t.Fatal(err)
	}
	flipped := bytes.Clone(good)
	flipped[len(flipped)/2] ^= 1
	without := func(name string) []content {
		var out []content
		for _, p := range testParts() {
			if p.Path != name {
				out = append(out, p)
			}
		}
		return out
	}
	all := []error{ErrWrongKey, ErrCorrupt, ErrUnknownFormat}
	for name, c := range map[string]struct {
		archive []byte
		id      age.Identity
		want    error
	}{
		"wrong key":      {good, identity(t), ErrWrongKey},
		"changed byte":   {flipped, id, ErrCorrupt},
		"newer format":   {seal(t, id, FormatVersion+1, testParts()), id, ErrUnknownFormat},
		"format missing": {seal(t, id, 0, testParts()), id, ErrUnknownFormat},
		"cut by a byte":  {good[:len(good)-1], id, ErrCorrupt},
		"extra byte":     {append(bytes.Clone(good), 0), id, ErrCorrupt},
		"empty":          {nil, id, ErrCorrupt},
		"no CA state":    {seal(t, id, FormatVersion, without(StatePath)), id, ErrCorrupt},
		"no secret":      {seal(t, id, FormatVersion, without(SecretPath)), id, ErrCorrupt},
	} {
		t.Run(name, func(t *testing.T) {
			err := extract(t, c.archive, c.id)
			for _, e := range all {
				if errors.Is(err, e) != (e == c.want) {
					t.Errorf("err = %v: is %q = %v", err, e, errors.Is(err, e))
				}
			}
		})
	}
}

// Whatever byte is changed, the archive is refused: every byte of the age header, and a
// sample of the payload, which one AEAD covers.
func TestExtractRefusesAnyChangedByte(t *testing.T) {
	id := identity(t)
	good := seal(t, id, FormatVersion, testParts())
	for i := 0; i < len(good); i++ {
		if i > 300 {
			i += 100
		}
		if i >= len(good) {
			break
		}
		b := bytes.Clone(good)
		b[i] ^= 1
		if err := extract(t, b, id); !errors.Is(err, ErrCorrupt) && !errors.Is(err, ErrWrongKey) {
			t.Fatalf("byte %d changed: %v", i, err)
		}
	}
}

// The recipient is public, so anyone can make an archive: its paths are not trusted.
func TestExtractRefusesOtherPaths(t *testing.T) {
	id := identity(t)
	for _, p := range []string{"../evil", "/tmp/evil", "storage/../../evil", "storage/x", "bootstrap.admin.token"} {
		parent := t.TempDir()
		dir := filepath.Join(parent, "d")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		b := seal(t, id, FormatVersion, append(testParts(), part(p, "x")))
		if _, _, err := Extract(bytes.NewReader(b), []age.Identity{id}, dir); !errors.Is(err, ErrCorrupt) {
			t.Errorf("%s: %v", p, err)
		}
		if e, _ := os.ReadDir(parent); len(e) != 1 {
			t.Errorf("%s: written outside the directory: %v", p, e)
		}
	}
}

func TestWriteArchiveRefusesDamagedContent(t *testing.T) {
	bad := part(StoreDir+"/index.json", "{}")
	bad.SHA256 = part("x", "[]").SHA256
	if err := writeArchive(io.Discard, &Manifest{Format: FormatVersion}, []content{bad}, []age.Recipient{identity(t).Recipient()}); err == nil {
		t.Fatal("no error")
	}
}

func TestWriteNeedsRecipient(t *testing.T) {
	if _, err := Write(io.Discard, Source{}, nil); err == nil {
		t.Fatal("no error")
	}
}

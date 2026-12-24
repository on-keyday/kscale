package desiredstate

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	castorage "github.com/on-keyday/kscale/ca/storage"
	"github.com/on-keyday/kscale/desiredstate/filewire"
)

var (
	// ErrWrongKey: the file is intact as far as can be told without its key, and none of
	// the keys given is the one it names.
	ErrWrongKey = errors.New("the desired state is encrypted with a key this control plane does not have")
	// ErrDamaged: the file was changed or cut off. A file without a header, from before
	// the desired state had its own key, does not name its key: for it this can also mean
	// that the CA secret is another one.
	ErrDamaged = errors.New("the desired state fails authentication")
	// ErrUnknownFileVersion: a newer control plane wrote the file.
	ErrUnknownFileVersion = errors.New("unknown version of the desired state file")
)

// fileVersion is the version of the file's encryption and header (filewire.Header); what
// is encrypted has a format of its own (FormatVersion). The form without a header, plain
// castorage AES-GCM under the CA secret, counts as version 1.
const fileVersion = 2

var fileMagic = [8]byte([]byte("KSDESIRE"))

// Key is a 32-byte secret and the place it came from, for messages.
type Key struct {
	Secret []byte
	Source string
}

func (k Key) String() string { return fmt.Sprintf("%s (%s)", KeyID(k.Secret), k.Source) }

// KeyID names a key without giving it away. The file has the id of its key in the clear.
func KeyID(secret []byte) string {
	id := keyID(secret)
	return hex.EncodeToString(id[:])
}

func keyID(secret []byte) [8]byte {
	h := castorage.KeyHash(secret, []byte("kscale desired state key id"))
	return [8]byte(h[:8])
}

// Keys are the keys a Manager has.
type Keys struct {
	// Current encrypts what is saved. A Manager that only loads needs none.
	Current Key
	// Old only decrypt. A file encrypted with one is encrypted with Current by the first
	// save, so an old key is needed only until then.
	Old []Key
	// CASecret opens a file without a header, and so does an old key: the CA secret may have
	// been replaced since. The first save encrypts that file with Current too.
	CASecret []byte
}

func (k Keys) all() []Key {
	var out []Key
	for _, c := range append([]Key{k.Current}, k.Old...) {
		if len(c.Secret) > 0 {
			out = append(out, c)
		}
	}
	return out
}

// find returns the key of a file with the header h.
func (k Keys) find(h *filewire.Header) (Key, error) {
	var have []string
	for _, c := range k.all() {
		if keyID(c.Secret) == h.KeyId {
			return c, nil
		}
		have = append(have, c.String())
	}
	if have == nil {
		have = []string{"none"}
	}
	return Key{}, fmt.Errorf("%w: it needs the key with id %x; the keys here: %s", ErrWrongKey, h.KeyId, strings.Join(have, ", "))
}

// notThere says what a failure to read the file at path means for a caller that takes a
// missing desired state as nothing to load: nil when the path is truly not there, an error
// when the path is there and what it leads to is not.
//
// That second case is a link to a place that is not there — the volume desired.dat lives on
// has not been mounted yet, or was never made. It reads as "no such file" exactly as an
// absent path does, and telling the two apart is what keeps the state: the control plane
// would start with an empty desired state, and the first save (castorage.saveToFile renames a
// new file over the path) would turn the link into a plain file holding that empty state,
// leaving what the link pointed at out of reach. cmd/controlplane's secretFromFile checks the
// key files the same way, so that a key is never made in place of one that is only unreadable.
func notThere(path string, readErr error) error {
	if !errors.Is(readErr, fs.ErrNotExist) {
		return readErr
	}
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	target, err := os.Readlink(path)
	if err != nil {
		return fmt.Errorf("%s is there, but reading it says there is no such file: %w", path, readErr)
	}
	return fmt.Errorf("%s is a link to %s, which is not there: the desired state may sit behind a mount that has "+
		"not happened yet. It is not read, and nothing is written over the link: %w", path, target, readErr)
}

// Check reports whether k has the key that the file at path names. It returns nil for a
// file that does not exist or has no header, and does not decrypt anything. A path that is
// there but leads to nothing is an error, not a file that does not exist (notThere).
func (k Keys) Check(path string) error {
	b, err := castorage.ReadFile(path)
	if err != nil {
		return notThere(path, err)
	}
	h, _, err := parseHeader(b)
	if err == nil && h != nil {
		_, err = k.find(h)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// ReadFile returns the decrypted content of the desired state file at path. current says
// that it is encrypted with k.Current. The error matches ErrWrongKey, ErrDamaged or
// ErrUnknownFileVersion when the file or the key is the cause.
func ReadFile(path string, k Keys) (data []byte, current bool, err error) {
	b, err := castorage.ReadFile(path)
	if err != nil {
		return nil, false, err
	}
	h, sealed, err := parseHeader(b)
	if err != nil {
		return nil, false, err
	}
	if h == nil {
		data, err := castorage.DecryptAESGCM(b, k.CASecret)
		for i := 0; err != nil && i < len(k.Old); i++ {
			if d, oerr := castorage.DecryptAESGCM(b, k.Old[i].Secret); oerr == nil {
				data, err = d, nil
			}
		}
		if err != nil {
			tried := "the CA secret does not open it"
			for _, o := range k.Old {
				tried += ", nor does the old key " + o.String()
			}
			return nil, false, fmt.Errorf("%w: it has no header, as a control plane from before the desired state had its own key wrote it, "+
				"and %s: either the CA secret was replaced since (give the one from then as an old key of the desired state), or the file is damaged: %w", ErrDamaged, tried, err)
		}
		return data, false, nil
	}
	key, err := k.find(h)
	if err != nil {
		return nil, false, err
	}
	aead, err := newAEAD(key.Secret)
	if err != nil {
		return nil, false, err
	}
	data, err = aead.Open(nil, nil, sealed, b[:len(b)-len(sealed)])
	if err != nil {
		return nil, false, fmt.Errorf("%w: it was changed or cut off (its key, %s, is here): %w", ErrDamaged, key, err)
	}
	return data, bytes.Equal(key.Secret, k.Current.Secret), nil
}

// parseHeader splits a file. The header is nil when it has none.
func parseHeader(b []byte) (*filewire.Header, []byte, error) {
	if !bytes.HasPrefix(b, fileMagic[:]) {
		return nil, nil, nil
	}
	h := &filewire.Header{}
	sealed, err := h.Decode(b)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: its header is cut off: %w", ErrDamaged, err)
	}
	// Before the key id is used: a changed id must not look like another key.
	if h.Sum != headerSum(h) {
		return nil, nil, fmt.Errorf("%w: its header is damaged", ErrDamaged)
	}
	if h.Version != fileVersion {
		return nil, nil, fmt.Errorf("%w: %d, and this control plane reads up to %d: a newer one wrote it", ErrUnknownFileVersion, h.Version, fileVersion)
	}
	return h, sealed, nil
}

// headerSum finds damage, not forgery: the header is authenticated with the content.
func headerSum(h *filewire.Header) [8]byte {
	c := *h
	c.Sum = [8]byte{}
	b := c.MustAppend(nil)
	sum := sha256.Sum256(b[:len(b)-len(c.Sum)])
	return [8]byte(sum[:8])
}

// writeFile replaces the file at path with data encrypted with key. Like
// castorage.SaveAESEncryptedDataToFile it fails when it cannot say that data is on disk.
func writeFile(path string, data, key []byte) error {
	aead, err := newAEAD(key)
	if err != nil {
		return err
	}
	h := &filewire.Header{Magic: fileMagic, Version: fileVersion, KeyId: keyID(key)}
	h.Sum = headerSum(h)
	header := h.MustAppend(nil)
	return castorage.SaveFile(path, aead.Seal(bytes.Clone(header), nil, data, header))
}

// newAEAD is AES-256-GCM that puts a random nonce before the ciphertext.
func newAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("the key of the desired state is %d bytes, want 32", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

package storage

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/on-keyday/kscale/ca/storage/index"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/hkdf"
)

func KeyHash(key []byte, data []byte) [64]byte {
	h := hmac.New(sha512.New, key)
	h.Write(data)
	var hash [64]byte
	copy(hash[:], h.Sum(nil))
	return hash
}

func DeriveKey(index uint64, context string, baseKey []byte) []byte {
	k := binary.BigEndian.AppendUint64([]byte{}, index)
	hkdf := hkdf.New(sha512.New, baseKey, nil, append(k, context...))
	var key [64]byte
	_, err := hkdf.Read(key[:])
	if err != nil {
		return nil
	}
	return key[:]
}

func CertInformation(name string, certData []byte, serial SerialNumber, now time.Time, validity ValidityInfo, idx uint64, hashKey []byte) (*index.CertIndex, error) {
	if len(name) > 255 {
		return nil, fmt.Errorf("name too long")
	}
	if len(certData) > 65535 {
		return nil, fmt.Errorf("certificate data too long")
	}
	hash := &index.CertIndex{}
	hash.CertLen = uint16(len(certData))
	hash.Pointer.Pointer = idx
	if !hash.Name.SetName([]uint8(name)) {
		return nil, fmt.Errorf("failed to set name")
	}
	hash.Common.NotBefore.Seconds = uint64(validity.NotBefore.Unix())
	hash.Common.NotAfter.Seconds = uint64(validity.NotAfter.Unix())
	hash.Common.UpdatedAt.Seconds = uint64(now.Unix())
	hash.SerialNumber = serial
	sum := KeyHash(hashKey, certData)
	copy(hash.CertificateHash.Hash[:], sum[:])
	return hash, nil
}

func PrivateKeyInformation(name string, privData []byte, idx uint64, now time.Time, validity ValidityInfo, hashedKey []byte) (*index.PrivateKeyIndex, error) {
	if len(privData) > 65535 {
		return nil, fmt.Errorf("private key data too long")
	}
	hash := &index.PrivateKeyIndex{}
	hash.PrivLen = uint16(len(privData))
	hash.Pointer.Pointer = idx
	hash.Common.NotBefore.Seconds = uint64(validity.NotBefore.Unix())
	hash.Common.NotAfter.Seconds = uint64(validity.NotAfter.Unix())
	hash.Common.UpdatedAt.Seconds = uint64(now.Unix())
	if !hash.Name.SetName([]uint8(name)) {
		return nil, fmt.Errorf("failed to set name")
	}
	sum := KeyHash(hashedKey, privData)
	copy(hash.PrivateKeyHash.Hash[:], sum[:])
	return hash, nil
}

func KeyPairInformation(name string, now time.Time, validity ValidityInfo, serial SerialNumber, privData, certData []byte, privIdx, certIdx uint64, hashKey []byte) (*index.KeyPairIndex, error) {
	certInfo, err := CertInformation(name, append(privData, certData...), serial, now, validity, certIdx, hashKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create certificate information: %w", err)
	}
	certInfo.CertLen = uint16(len(certData)) // adjust cert length only
	keyPair := &index.KeyPairIndex{
		PrivLen: uint16(len(privData)),
		Cert:    *certInfo,
	}
	return keyPair, nil
}

func BlobInformation(name string, data []byte, idx uint64, now time.Time, validity ValidityInfo, hashKey []byte) (*index.BlobIndex, error) {
	// no length limit for blob data
	hash := &index.BlobIndex{}
	hash.BlobLen = uint64(len(data))
	hash.Pointer.Pointer = idx
	hash.Common.NotBefore.Seconds = uint64(validity.NotBefore.Unix())
	hash.Common.NotAfter.Seconds = uint64(validity.NotAfter.Unix())
	hash.Common.UpdatedAt.Seconds = uint64(now.Unix())
	if !hash.Name.SetName([]uint8(name)) {
		return nil, fmt.Errorf("failed to set name")
	}
	sum := KeyHash(hashKey, data)
	copy(hash.BlobHash.Hash[:], sum[:])
	return hash, nil
}

// SavePasswordEncryptedDataToFile writes path with a password-encrypted blob. A directory
// fsync that fails after the rename fails the save, as it does in SaveAESEncryptedDataToFile:
// this is how a client's bootstrap info is saved (ca/save.go), and its first save creates
// the file with a bootstrap token that the enrollment has already spent. If that rename were
// lost without a word, the file would simply be gone and the client could not enroll again;
// the caller has to hear of the failed save to say so.
func SavePasswordEncryptedDataToFile(path string, data []byte, password string) error {
	encData, err := EncryptDataWithPassword(data, password)
	if err != nil {
		return err
	}
	return saveToFile(path, encData, false)
}

// SaveAESEncryptedDataToFile writes path with an AES-GCM-encrypted blob. A directory fsync
// that fails after the rename fails the save: the callers report their data as on disk when
// this returns, and none can recover a lost rename on its own. desiredstate's Flush promises
// exactly that (its package doc, "When a change is on disk"): ignoring the failure would
// report a change as done that the next power loss may silently undo.
func SaveAESEncryptedDataToFile(path string, data []byte, key []byte) error {
	encData, err := EncryptAESGCM(data, key)
	if err != nil {
		return err
	}
	return saveToFile(path, encData, false)
}

// SaveFile replaces path with data as it is (mode 0600), as strictly as
// SaveAESEncryptedDataToFile: for a key, and for data its caller has encrypted.
func SaveFile(path string, data []byte) error { return saveToFile(path, data, false) }

// ReadFile reads a file that one of the Save functions writes, and removes what a save
// that was cut off has left beside it.
func ReadFile(path string) ([]byte, error) {
	if real, err := ResolveLink(path); err == nil { // the saves put their temporary there
		removeTempRemnants(real)
	}
	return os.ReadFile(path)
}

// SaveCAStateEncryptedDataToFile writes the CA state file; ca.go's saveCAState is its only
// caller. Unlike SaveAESEncryptedDataToFile it does not fail the save when the directory
// fsync after the rename fails: every CA change writes the storage first and the state
// after it, so a state save that loses its rename leaves at worst the previous version —
// exactly what a crash just before the rename leaves, which the start-up handles (the
// storage ends up ahead of the state and the state is caught up, newFromCAStateAt). Failing
// the save instead made a CA enrollment fail whose certificate the storage had fully
// written: the node received no certificate, and its retry hit ErrExist until an admin
// revoked that record.
//
// The tolerance needs a previous version to fall back to, so the save that creates the
// file is strict, like SaveAESEncryptedDataToFile. Losing the very first rename leaves no
// ca_state.dat at all — not an older one the start-up could catch up — and once something
// was issued, the control plane does not start without it (cmd/controlplane's setupCA). A
// failed first save has to reach the caller before anything is.
func SaveCAStateEncryptedDataToFile(path string, data []byte, key []byte) error {
	encData, err := EncryptAESGCM(data, key)
	if err != nil {
		return err
	}
	// Whether the file already exists says which save this is. A stat error that is not
	// ErrNotExist keeps the tolerance: it cannot prove the file is absent.
	_, statErr := os.Stat(path)
	return saveToFile(path, encData, !errors.Is(statErr, os.ErrNotExist))
}

// saveToFile replaces path with data so that, whenever the process or the machine stops,
// path holds either the previous content or the new one, never a mix or a truncated file.
// It used to rewrite path in place (O_TRUNC), and a crash in the middle left an AES-GCM blob
// that no longer authenticated: the CA state could not be read and the control plane did
// not start. The data goes to a temporary file in the same directory, which is synced,
// renamed over path, and then the directory is synced so the rename itself is durable
// (rename alone orders nothing on some file systems; Pillai et al., OSDI '14).
//
// A crash can leave the temporary file (".<name>.tmp-*") behind; it is never read, and
// the next Load sweeps it (removeTempRemnants).
//
// When path is a link, the file it leads to is replaced, in that file's directory, and the
// link stays (ResolveLink). A link that leads nowhere fails the save.
//
// dirSyncOptional says what a directory fsync failing after the rename means for the save:
// the exported Save* functions above say which of the two each caller uses and why.
// For the strict ones, a file system that cannot fsync a directory at all (EINVAL, ENOTSUP)
// is not such a failure: nothing here was lost, and their promise is what that file system
// can deliver at best.
func saveToFile(path string, data []byte, dirSyncOptional bool) error {
	path, err := ResolveLink(path)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	renamed := false
	defer func() {
		if !renamed {
			os.Remove(tmp.Name())
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if err := writeTemp(tmp, data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	renamed = true
	d, err := os.Open(dir)
	if err != nil {
		if dirSyncOptional {
			return nil
		}
		return fmt.Errorf("open directory to sync after rename: %w", err)
	}
	defer d.Close()
	if err := syncDir(d); err != nil && !dirSyncOptional && !errors.Is(err, syscall.EINVAL) && !errors.Is(err, syscall.ENOTSUP) {
		// The new content is in place, but the rename may not survive a power loss. The
		// caller must know: it may report this file's new state as on disk otherwise
		// (see SaveAESEncryptedDataToFile and SavePasswordEncryptedDataToFile for which
		// files tolerate the failure and why).
		return fmt.Errorf("%w: %w", ErrDirSyncAfterRename, err)
	}
	return nil
}

// syncDir syncs the directory after the rename, so the rename itself is durable. Tests
// replace it to fail the sync after the rename has happened, as a failing disk does.
var syncDir = func(d *os.File) error { return d.Sync() }

// ErrDirSyncAfterRename is what a strict save (SaveAESEncryptedDataToFile,
// SavePasswordEncryptedDataToFile) reports when the file was renamed into place but the
// directory fsync that makes the rename durable failed: the new content is there, but a
// power loss may still bring back the previous version. Callers that promise "on disk"
// treat such a save as failed; they need not inspect the error further.
var ErrDirSyncAfterRename = errors.New("sync directory after rename")

// SetSyncDirForTest replaces the directory fsync used after the rename and returns the
// previous one, so a caller package's test (ca, desiredstate) can make the sync fail after
// the rename has happened, as a failing disk does. Production code must not call it.
func SetSyncDirForTest(f func(*os.File) error) func(*os.File) error {
	prev := syncDir
	syncDir = f
	return prev
}

// writeTemp writes the new content to the temporary file. Tests replace it to stop the
// write part way, as a crash or a full disk does.
var writeTemp = func(f *os.File, data []byte) error {
	_, err := f.Write(data)
	return err
}

// removeTempRemnants deletes the temporary files saveToFile left in path's directory when
// an earlier process died between writing one and renaming it. They hold the same
// encrypted content as path, nothing ever reads them, and a data directory should not
// keep them forever. The sweep is scoped to this file's own name, so a save of a
// different file in progress — here or in another process — keeps its temporary. Loading
// is the first thing every user of these files does, before it saves again.
// (The dataplane checkpoint sweeps the same way at start, startCheckpoint in
// dataplane/checkpoint.go.)
func removeTempRemnants(path string) {
	dir, base := filepath.Dir(path), filepath.Base(path)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	prefix := "." + base + ".tmp-"
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), prefix) {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

func LoadPasswordEncryptedDataFromFile(path string, password string) ([]byte, error) {
	encData, err := ReadFile(path)
	if err != nil {
		return nil, err
	}
	return DecryptDataWithPassword(encData, password)
}

func LoadAESEncryptedDataFromFile(path string, key []byte) ([]byte, error) {
	encData, err := ReadFile(path)
	if err != nil {
		return nil, err
	}
	return DecryptAESGCM(encData, key)
}

func EncryptDataWithPassword(data []byte, password string) ([]byte, error) {
	salt := make([]byte, 16)
	_, err := rand.Read(salt)
	if err != nil {
		return nil, err
	}
	key := argon2.IDKey([]byte(password), salt, 3, 64*1024, 4, 32)
	encData, err := EncryptAESGCM(data, key)
	if err != nil {
		return nil, err
	}
	// format EncryptedDataPassword:
	//    salt :[16]u8
	//    encrypted_data :EncryptedDataAESGCM
	encWithSalt := make([]byte, 16+len(encData))
	copy(encWithSalt[:16], salt)
	copy(encWithSalt[16:], encData)
	return encWithSalt, nil
}

func EncryptAESGCM(data, key []byte) ([]byte, error) {
	// format EncryptedDataAESGCM:
	//	 nonce :[nonce_size]u8
	//	 encrypted_data :[..]u8
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aesgcm.NonceSize())
	_, err = rand.Read(nonce)
	if err != nil {
		return nil, err
	}
	ciphertext := aesgcm.Seal(nil, nonce, data, nil)
	return append(nonce, ciphertext...), nil
}

func DecryptDataWithPassword(encData []byte, password string) ([]byte, error) {
	if len(encData) < 16 {
		return nil, errors.New("ciphertext too short")
	}
	salt := encData[:16]
	ciphertext := encData[16:]
	key := argon2.IDKey([]byte(password), salt, 3, 64*1024, 4, 32)
	return DecryptAESGCM(ciphertext, key)
}

func DecryptAESGCM(encData, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonceSize := aesgcm.NonceSize()
	if len(encData) < nonceSize {
		return nil, errors.New("ciphertext too short")
	}
	nonce, ciphertext := encData[:nonceSize], encData[nonceSize:]
	plaintext, err := aesgcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, err
	}
	return plaintext, nil
}

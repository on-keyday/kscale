package storage

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/on-keyday/kscale/ca/storage/index"
)

// IsStorageFile reports whether name is one a directory storage gives a file of its own:
// index.dat, or fileName of some number. A backup takes only these, and a restore accepts
// only these (package cpbackup).
func IsStorageFile(name string) bool {
	if name == "index.dat" {
		return true
	}
	digits, ok := strings.CutPrefix(name, "file_")
	if !ok {
		return false
	}
	n, err := strconv.ParseUint(digits, 10, 64)
	return err == nil && fileName(n) == name // not file_007
}

// SnapshotDir returns the files of a directory storage (IsStorageFile; anything else in
// the directory is not the storage's), as they are on disk between two changes: every
// change holds certMapLock. The contents stay encrypted with the storage's master secret.
func SnapshotDir(st CertificateStorage) (map[string][]byte, error) {
	s, ok := st.(*dirStorage)
	if !ok {
		return nil, errors.New("only a directory storage can be backed up")
	}
	s.certMapLock.RLock()
	defer s.certMapLock.RUnlock()
	entries, err := fs.ReadDir(s.dir.FS(), ".")
	if err != nil {
		return nil, err
	}
	files := make(map[string][]byte, len(entries))
	for _, e := range entries {
		if !IsStorageFile(e.Name()) {
			continue
		}
		b, err := s.dir.ReadFile(e.Name())
		if err != nil {
			return nil, err
		}
		files[e.Name()] = b
	}
	s.certFileLock.Lock()
	if s.intactIndex != nil {
		files["index.dat"] = bytes.Clone(s.intactIndex)
	}
	s.certFileLock.Unlock()
	if _, ok := files["index.dat"]; !ok {
		return nil, errors.New("the storage has no index.dat")
	}
	return files, nil
}

// RecordFiles looks at the files in the directory of a storage without opening it. found says
// that it has any, lost that it has files of records and no index of them: opened, it would
// start an empty index over them. A storage writes its index before the first record's file.
func RecordFiles(dir string) (found, lost bool, err error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false, false, err
	}
	indexed, records := false, false
	for _, e := range entries {
		switch {
		case !IsStorageFile(e.Name()):
		case e.Name() == "index.dat":
			b, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				return false, false, err
			}
			indexed = !blankIndex(b)
		default:
			records = true
		}
	}
	return indexed || records, records && !indexed, nil
}

// HoldsMoreThanNewCAs reports whether more was ever written to st than the key pair that the
// creation of a CA begins with: a certificate or a token was issued, now revoked or expired
// ones included. Creations that stopped before their CA state was saved leave only that, one
// key pair under a manager of its own each, and such a CA was never used.
//
// Every write counts in the record counter, and every key pair's manager has a serial.
func HoldsMoreThanNewCAs(st CertificateStorage) (bool, error) {
	s, ok := st.(*dirStorage)
	if !ok {
		return false, errors.New("only a directory storage can be checked")
	}
	s.certMapLock.RLock()
	defer s.certMapLock.RUnlock()
	return s.recordCounter > uint64(len(s.highestSerials)), nil
}

// recordRef names a record and how to read its content back.
type recordRef struct {
	mgrID index.ManagerID
	name  string
	kind  index.IndexKind
}

// recordsValidAt lists the live records whose NotAfter is after at. The cutoff makes the
// list independent of when the expired ones were last pruned, so the list taken from a
// running storage and the one from a copy of its files agree for the same at.
func (s *dirStorage) recordsValidAt(at time.Time) []recordRef {
	s.certMapLock.RLock()
	defer s.certMapLock.RUnlock()
	var refs []recordRef
	add := func(mgrID index.ManagerID, name string, kind index.IndexKind, c *index.IndexCommonInfo) {
		if int64(c.NotAfter.Seconds) > at.Unix() {
			refs = append(refs, recordRef{mgrID, name, kind})
		}
	}
	for id, m := range s.certs {
		for n, e := range m {
			add(id, n, index.IndexKind_Cert, &e.Value.Common)
		}
	}
	for id, m := range s.keypairs {
		for n, e := range m {
			add(id, n, index.IndexKind_Keypair, &e.Value.Cert.Common)
		}
	}
	for id, m := range s.privKeys {
		for n, e := range m {
			add(id, n, index.IndexKind_Priv, &e.Value.Common)
		}
	}
	for id, m := range s.blobs {
		for n, e := range m {
			add(id, n, index.IndexKind_Blob, &e.Value.Common)
		}
	}
	return refs
}

// CountRecordsValidAt counts the live records (certificates, key pairs, private keys and
// blobs of every manager) whose NotAfter is after at.
func CountRecordsValidAt(st CertificateStorage, at time.Time) (int, error) {
	s, ok := st.(*dirStorage)
	if !ok {
		return 0, errors.New("only a directory storage can be counted")
	}
	return len(s.recordsValidAt(at)), nil
}

// VerifyRecordsValidAt reads the content of every record CountRecordsValidAt counts,
// checking it against its index entry, and returns their number. The error names every
// record that does not read back.
func VerifyRecordsValidAt(st CertificateStorage, at time.Time) (int, error) {
	s, ok := st.(*dirStorage)
	if !ok {
		return 0, errors.New("only a directory storage can be verified")
	}
	refs := s.recordsValidAt(at)
	var errs []error
	for _, r := range refs {
		var err error
		switch r.kind {
		case index.IndexKind_Cert:
			_, err = s.LoadCertificate(r.mgrID, r.name)
		case index.IndexKind_Keypair:
			_, _, err = s.LoadKeyPair(r.mgrID, r.name)
		case index.IndexKind_Priv:
			_, err = s.LoadPrivateKey(r.mgrID, r.name)
		case index.IndexKind_Blob:
			_, err = s.LoadBlob(r.mgrID, r.name)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("CA storage record %q (%s): %w", r.name, r.kind, err))
		}
	}
	return len(refs), errors.Join(errs...)
}

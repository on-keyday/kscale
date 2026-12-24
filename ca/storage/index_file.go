package storage

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"syscall"

	"github.com/on-keyday/kscale/ca/storage/index"
)

// How index.dat is written.
//
// Its header authenticates the record counter and, through its key, the size of the file, so
// a record and the header have to change together. They used to be two writes in place, and
// a stop between them left an index that did not open: the control plane did not start. Now
// every change writes the whole index to indexTempName, syncs it, and renames it over
// index.dat: whenever the process or the machine stops, index.dat is the index before the
// change or the one after it. The format is the same, so a control plane from before this
// opens it. The cost is a copy of the index (some hundred bytes per record) for each change.
//
// Two cases still see the two writes: an index that such an older control plane left between
// them, which openIndex and finishCutRewrite repair, and a full disk (rewriteInPlace).

const (
	indexName = "index.dat"
	// indexTempName is not IsStorageFile's: no backup takes it, and nothing reads it. A stop
	// leaves at most this one, which the next change overwrites.
	indexTempName = "index.dat.new"
)

// errIndexInDoubt is in the error of an index write that may have reached the disk.
var errIndexInDoubt = errors.New("the change may be in the CA storage's index all the same")

func noSpace(err error) bool {
	return errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT)
}

// syncStorageDir makes the names in dir durable. A file system that cannot sync a directory
// at all is no error, as in saveToFile. Tests replace it.
var syncStorageDir = func(dir *os.Root) error {
	d, err := dir.Open(".")
	if err != nil {
		return err
	}
	defer d.Close()
	if err := d.Sync(); err != nil && !errors.Is(err, syscall.EINVAL) && !errors.Is(err, syscall.ENOTSUP) {
		return fmt.Errorf("sync storage directory: %w", err)
	}
	return nil
}

func readIndex(f *os.File) ([]byte, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	data := make([]byte, info.Size())
	if _, err := io.ReadFull(io.NewSectionReader(f, 0, info.Size()), data); err != nil {
		return nil, fmt.Errorf("read the index: %w", err)
	}
	return data, nil
}

func headerCipher(size int, secret []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(DeriveKey(uint64(size), fileHeaderEncryptionContext, secret)[:32])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

const headerNonceSize = 12

// sealHeader writes the header of data, a whole index, for its size and counter.
func sealHeader(data []byte, counter uint64, secret []byte) error {
	if len(data) < index.IndexFileHeaderSize {
		return errors.New("index too small for its header")
	}
	gcm, err := headerCipher(len(data), secret)
	if err != nil {
		return err
	}
	nonce := data[:headerNonceSize]
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	gcm.Seal(data[headerNonceSize:headerNonceSize], nonce, binary.BigEndian.AppendUint64(nil, counter), nil)
	return nil
}

// openHeader returns the record counter in the header of data, if that is the header of an
// index of size bytes.
func openHeader(data []byte, size int, secret []byte) (uint64, error) {
	gcm, err := headerCipher(size, secret)
	if err != nil {
		return 0, err
	}
	counter, err := gcm.Open(nil, data[:headerNonceSize], data[headerNonceSize:index.IndexFileHeaderSize], nil)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint64(counter), nil
}

// writeIndexFile makes data the content of index.dat in dir and returns the open file. The
// file is not nil when index.dat was replaced, also with an error (errIndexInDoubt).
func writeIndexFile(dir *os.Root, data []byte) (_ *os.File, err error) {
	f, err := dir.OpenFile(indexTempName, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0600)
	if err != nil {
		return nil, err
	}
	err = writeTemp(f, data)
	if err == nil {
		err = f.Sync()
	}
	if err == nil {
		err = dir.Rename(indexTempName, indexName)
	}
	if err != nil {
		f.Close()
		dir.Remove(indexTempName)
		return nil, err
	}
	if err := syncStorageDir(dir); err != nil {
		return f, fmt.Errorf("%w: %w", errIndexInDoubt, err)
	}
	return f, nil
}

// writeIndexAt is a write of rewriteInPlace. Tests replace it.
var writeIndexAt = (*os.File).WriteAt

// replaceIndex seals data with counter and makes it the index. certFileLock held.
func (c *dirStorage) replaceIndex(data []byte, counter uint64) error {
	if err := sealHeader(data, counter, c.storageMasterKey); err != nil {
		return err
	}
	f, err := writeIndexFile(c.dir, data)
	if f != nil {
		c.certIndex.Close()
		c.certIndex = f
	}
	return err
}

// rewriteInPlace changes the index f from old to data, which differ in the n bytes at offset
// and in the header. After a stop between the two the next start repairs the index
// (finishCutRewrite). A stop that cuts the record itself leaves an index that does not open.
// A write that fails is undone, or the next change would copy the cut record.
func rewriteInPlace(f *os.File, old, data []byte, offset int64, n int) error {
	write := func(b []byte) error {
		if _, err := writeIndexAt(f, b[offset:offset+int64(n)], offset); err != nil {
			return err
		}
		_, err := writeIndexAt(f, b[:index.IndexFileHeaderSize], 0)
		return err
	}
	err := write(data)
	if err != nil {
		err = errors.Join(err, write(old))
	}
	if err = errors.Join(err, f.Sync()); err != nil {
		return fmt.Errorf("%w: %w", errIndexInDoubt, err)
	}
	return nil
}

// openIndex opens index.dat in dir, makes an empty one when there is none, and returns the
// record counter in its header.
//
// When an older control plane stopped while it appended a record, the header is still the one
// of the index without that record. The record is dropped: whoever asked for it was never
// told that it was saved. That gives nothing to somebody who can write to the disk: the index
// that is left is one the header was written for, which they could have put there themselves,
// and the CA refuses one older than its state.
func openIndex(dir *os.Root, secret []byte) (_ *os.File, counter uint64, err error) {
	f, err := dir.OpenFile(indexName, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, 0, err
	}
	defer func() {
		if err != nil {
			f.Close()
		}
	}()
	data, err := readIndex(f)
	if err != nil {
		return nil, 0, err
	}
	replace := func(data []byte) error {
		nf, err := writeIndexFile(dir, data)
		if nf != nil {
			f.Close()
			f = nf
		}
		return err
	}
	// Zeros only: an older control plane stopped while it made the index.
	if len(data) == 0 || bytes.Equal(data, make([]byte, index.IndexFileHeaderSize)) {
		data = make([]byte, index.IndexFileHeaderSize)
		if err := sealHeader(data, 0, secret); err != nil {
			return nil, 0, err
		}
		if err := replace(data); err != nil {
			return nil, 0, fmt.Errorf("failed to write index header: %w", err)
		}
		return f, 0, nil
	}
	if len(data) < index.IndexFileHeaderSize {
		return nil, 0, errors.New("corrupted index file")
	}
	counter, headerErr := openHeader(data, len(data), secret)
	if headerErr == nil {
		return f, counter, nil
	}
	// The appended record is whole, and the last one, or it is cut and does not read.
	last, end := int64(index.IndexFileHeaderSize), int64(index.IndexFileHeaderSize)
	for {
		_, _, _, rec, err := readHeaderAndDecrypt(f, end, secret)
		if err != nil {
			break
		}
		last, end = end, end+int64(len(rec))
	}
	size := end
	if end == int64(len(data)) {
		size = last
	}
	if counter, err = openHeader(data, int(size), secret); err != nil {
		return nil, 0, fmt.Errorf("failed to read index header: %w", headerErr)
	}
	slog.Warn("the CA storage's index had a record whose write was cut off; it is dropped", "offset", size, "bytes", int64(len(data))-size)
	if err := replace(data[:size]); err != nil {
		return nil, 0, fmt.Errorf("failed to repair the index: %w", err)
	}
	return f, counter, nil
}

// finishCutRewrite is for an index whose records, all readable, are ahead of its header. By
// one, a record was rewritten in place and the write of the header after it did not happen.
// The record's previous content is gone, so the change is completed: finishCutRewrite writes the
// header and returns the file that replaces f, which it closes. By more, no single stop
// leaves that, and the header is from an older index.
func finishCutRewrite(dir *os.Root, f *os.File, headerCounter, recordCounter uint64, secret []byte) (*os.File, error) {
	if recordCounter != headerCounter+1 {
		return nil, fmt.Errorf("record counter mismatch: the index's header has %d, its records %d", headerCounter, recordCounter)
	}
	data, err := readIndex(f)
	if err != nil {
		return nil, err
	}
	if err := sealHeader(data, recordCounter, secret); err != nil {
		return nil, err
	}
	nf, err := writeIndexFile(dir, data)
	if err != nil {
		if nf != nil {
			nf.Close()
		}
		return nil, fmt.Errorf("failed to repair the index: %w", err)
	}
	slog.Warn("the CA storage's index had a rewritten record without the header that belongs to it; the change is completed", "record_counter", recordCounter)
	f.Close()
	return nf, nil
}

// RemoveUnreferencedFiles removes the files of records (fileName) that no record names, or
// only revoked ones, and returns how many. A stop during a save leaves one. A control plane
// from before updates wrote new files cannot save over it: after a rollback, one save fails
// for each.
//
// The file of a record that only expired stays: the clock may be wrong. Call it at the start,
// and only once the CA has accepted the index: beside an older copy of the index, the files
// of the newer one look like nobody's. (An older copy of both the index and the CA state is
// accepted, and then the newer files do go.)
func RemoveUnreferencedFiles(st CertificateStorage) (removed int, _ error) {
	s, ok := st.(*dirStorage)
	if !ok {
		return 0, errors.New("only a directory storage has files")
	}
	s.certMapLock.Lock()
	defer s.certMapLock.Unlock()
	info, err := s.certIndex.Stat()
	if err != nil {
		return 0, err
	}
	named := map[string]bool{indexName: true}
	for offset := int64(index.IndexFileHeaderSize); offset < info.Size(); {
		idx, _, _, rec, err := readHeaderAndDecrypt(s.certIndex, offset, s.storageMasterKey)
		if err != nil {
			return 0, fmt.Errorf("record at offset %d of the index: %w", offset, err)
		}
		offset += int64(len(rec))
		if ptr, common := contentOf(idx); !common.Revoked() {
			named[fileName(ptr)] = true
		}
	}
	entries, err := fs.ReadDir(s.dir.FS(), ".")
	if err != nil {
		return 0, err
	}
	var errs []error
	for _, e := range entries {
		if !IsStorageFile(e.Name()) || named[e.Name()] {
			continue
		}
		if err := s.dir.Remove(e.Name()); err != nil {
			errs = append(errs, err)
			continue
		}
		removed++
	}
	return removed, errors.Join(errs...)
}

// contentOf returns the number of the file idx names, and what every kind of record has.
func contentOf(idx *index.Index) (uint64, *index.IndexCommonInfo) {
	switch idx.Kind {
	case index.IndexKind_Cert:
		return idx.Cert().Pointer.Pointer, &idx.Cert().Common
	case index.IndexKind_Keypair:
		return idx.KeyPair().Cert.Pointer.Pointer, &idx.KeyPair().Cert.Common
	case index.IndexKind_Priv:
		return idx.Priv().Pointer.Pointer, &idx.Priv().Common
	default: // readHeaderAndDecrypt refuses any other kind
		return idx.Blob().Pointer.Pointer, &idx.Blob().Common
	}
}

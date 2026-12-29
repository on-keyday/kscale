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
	"slices"
	"syscall"

	"github.com/on-keyday/kscale/ca/storage/index"
)

// How index.dat is written.
//
// Its header authenticates the record counter and, through its key, the size of the file, so
// a record and the header have to change together. They used to be two writes in place, and
// a stop between them left an index that did not open: the control plane did not start. Now
// every change writes the whole index to indexTempName, syncs it, and exchanges the names of
// the two files: whenever the process or the machine stops, index.dat is the index before the
// change or the one after it. The format is the same, so a control plane from before this
// opens it. The cost is a copy of the index (some hundred bytes per record) for each change.
//
// The file that was index.dat stays as indexTempName, and the next change writes over it. So a
// certificate or a token can be revoked on a full disk just as safely: the space for the new
// index is there already (reserveSpare), except on a file system that copies on write (btrfs,
// ZFS).
//
// Two cases still see the two writes: an index that such an older control plane left between
// them, which openIndex and finishCutRewrite repair, and a full disk without that reserve
// (rewriteInPlace), which syncs before it truncates a file that gets shorter. The repairs need
// no space either. The control plane as a whole does: it saves its CA state at every start
// (docs/cp-data-dir.md).

const (
	indexName = "index.dat"
	// indexTempName is not IsStorageFile's: no backup takes it, and nothing reads it. It is the
	// next index while that is written, and in between the space for it.
	indexTempName = "index.dat.new"
)

// errIndexInDoubt is in the error of an index write that may have reached the disk.
var errIndexInDoubt = errors.New("the change may be in the CA storage's index all the same")

func noSpace(err error) bool {
	return errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT)
}

// syncNames makes the names in dir durable. A file system that cannot sync a directory at all
// is no error, as in saveToFile, but durable is false: nothing is known of the disk then.
func syncNames(dir *os.Root) (durable bool, _ error) {
	err := syncStorageDir(dir)
	if errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENOTSUP) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("sync storage directory: %w", err)
	}
	return true, nil
}

// syncStorageDir syncs dir. Tests replace it.
var syncStorageDir = func(dir *os.Root) error {
	d, err := dir.Open(".")
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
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
// file is not nil when index.dat was replaced. With an error, that may then not be on the
// disk; durable says that it is.
//
// useSpare writes over the file indexTempName. That needs durable names: when the disk may
// still have that file as index.dat, a power loss during the write would leave a cut index.
// Without useSpare a new file is made.
func writeIndexFile(dir *os.Root, data []byte, useSpare bool) (_ *os.File, durable bool, err error) {
	if !useSpare {
		if err := dir.Remove(indexTempName); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, false, err
		}
	}
	f, err := dir.OpenFile(indexTempName, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, false, err
	}
	reserved := int64(0)
	info, err := f.Stat()
	if err == nil {
		reserved = info.Size()
		err = writeTemp(f, data)
	}
	if err == nil {
		err = f.Truncate(int64(len(data)))
	}
	if err == nil {
		err = f.Sync()
	}
	if err == nil && exchangeNames(dir, indexTempName, indexName) != nil {
		// Not every file system can. The next change then needs space for a new file,
		// which reserveSpare takes beforehand.
		err = dir.Rename(indexTempName, indexName)
	}
	if err != nil {
		// The disk gets back what this write took of it, and the reserve stays.
		if reserved == 0 {
			dir.Remove(indexTempName)
		} else {
			f.Truncate(reserved)
		}
		f.Close()
		return nil, false, err
	}
	durable, err = syncNames(dir)
	return f, durable, err
}

// syncNamesAgain makes the names durable when that is not known of them. certFileLock held.
func (c *dirStorage) syncNamesAgain() (err error) {
	if !c.spareUsable {
		c.spareUsable, err = syncNames(c.dir)
	}
	return err
}

// reserveSpare gives the file indexTempName the space that an index of size bytes needs, so
// that a record can be rewritten when the disk is full. Without the space for that it leaves
// the file as it was. certFileLock held.
func (c *dirStorage) reserveSpare(size int64) {
	if !c.spareUsable {
		return
	}
	f, err := c.dir.OpenFile(indexTempName, os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	defer f.Close()
	have, err := f.Seek(0, io.SeekEnd)
	if err != nil || have >= size {
		return
	}
	if err := writeTemp(f, make([]byte, size-have)); err != nil {
		f.Truncate(have)
	}
}

// writeIndexAt and syncIndexInPlace are what rewriteInPlace does to the file. Tests replace them.
var (
	writeIndexAt     = (*os.File).WriteAt
	syncIndexInPlace = (*os.File).Sync
)

// currentIndex returns a copy of the index to make the next change to. certFileLock held.
func (c *dirStorage) currentIndex() ([]byte, error) {
	if c.intactIndex != nil {
		return bytes.Clone(c.intactIndex), nil
	}
	return readIndex(c.certIndex)
}

// replaceIndex makes data, a whole index with its header, the index. replaced with an error:
// the index is data, but may not be on the disk. certFileLock held.
func (c *dirStorage) replaceIndex(data []byte) (replaced bool, _ error) {
	f, durable, err := writeIndexFile(c.dir, data, c.spareUsable)
	if f == nil {
		return false, err
	}
	c.certIndex.Close()
	c.certIndex = f
	c.spareUsable = durable
	if err == nil {
		c.intactIndex = nil
		c.reserveSpare(int64(len(data)))
	} else if c.intactIndex != nil {
		c.intactIndex = data // a power loss may bring the damaged file back
	}
	return true, err
}

// addToIndex replaces the index old with data, which has one record more, at its end or in
// place of a revoked one.
//
// When that is left in doubt, old is put back. Nobody is told that the record was saved, so
// the storage does not know it, and every new try would append one more. When that fails too, old
// is kept as intactIndex: the next change is made to old, not to what index.dat has. Only a stop
// before the next change or repairIndex leaves the record, one at most. A rewritten record is not
// put back: it may be a revocation, which is better kept than lost. certFileLock held.
func (c *dirStorage) addToIndex(old, data []byte, counter uint64) error {
	if err := sealHeader(data, counter, c.storageMasterKey); err != nil {
		return err
	}
	replaced, err := c.replaceIndex(data)
	if err == nil || !replaced {
		return err
	}
	// With its own header: after a rewrite in doubt that is ahead of c.recordCounter.
	c.intactIndex = old
	if undoErr := c.writeIntactIndex(); undoErr != nil {
		return fmt.Errorf("%w: %w", errIndexInDoubt, errors.Join(err, undoErr))
	}
	return fmt.Errorf("the record was not saved: %w", err)
}

// changeIndex replaces the index old with data, which differ in the n bytes at offset and in
// the header. certFileLock held.
func (c *dirStorage) changeIndex(old, data []byte, offset int64, n int) error {
	replaced, err := c.replaceIndex(data)
	if replaced && err != nil {
		return fmt.Errorf("%w: %w", errIndexInDoubt, err)
	}
	if noSpace(err) {
		// A full disk must not keep a certificate or a token from being revoked, also when
		// there was no space to reserve. This needs none, except on a file system that copies
		// on write.
		return c.rewriteInPlace(old, data, offset, n)
	}
	return err
}

// rewriteInPlace changes index.dat from old to data, which differ in the n bytes at offset
// and in the header. After a stop between the two the next start repairs the index
// (finishCutRewrite). A stop that cuts a record itself leaves an index that does not open.
//
// A write that fails is undone. When that fails too, or a sync does, index.dat may hold a cut
// record on the disk, and then does not open: what it should hold is kept as intactIndex, from
// which the next change, or repairIndex, writes all of it. (Syncing again would not do: a file
// system may drop what it could not write.) certFileLock held.
func (c *dirStorage) rewriteInPlace(old, data []byte, offset int64, n int) error {
	if c.intactIndex != nil { // index.dat is not old, and may be longer
		offset, n = index.IndexFileHeaderSize, len(data)-index.IndexFileHeaderSize
	}
	// The sync that shortening index.dat needs, kept as a sync error of the whole change: what
	// the disk may have then is known no better by a sync that works after it.
	var syncErr error
	write := func(b []byte) error {
		if _, err := writeIndexAt(c.certIndex, b[offset:offset+int64(n)], offset); err != nil {
			return err
		}
		if _, err := writeIndexAt(c.certIndex, b[:index.IndexFileHeaderSize], 0); err != nil {
			return err
		}
		// Sync before shortening it. A stop between the record and the Truncate leaves one
		// record after those its header was written for, which openIndex drops; a Truncate that
		// reaches the disk without that header leaves an index whose size no header is for, and
		// no start opens it.
		if info, err := c.certIndex.Stat(); err == nil && info.Size() > int64(len(b)) {
			if err := syncIndexInPlace(c.certIndex); err != nil {
				syncErr = errors.Join(syncErr, err)
				return err
			}
		}
		return c.certIndex.Truncate(int64(len(b)))
	}
	want, err := data, write(data)
	var undoErr error
	if err != nil {
		want, undoErr = old, write(old)
	}
	// The names too: the disk may still have another file as index.dat, after a change whose
	// sync of the names failed.
	syncErr = errors.Join(syncErr, syncIndexInPlace(c.certIndex), c.syncNamesAgain())
	c.intactIndex = nil
	if undoErr != nil || syncErr != nil {
		c.intactIndex = want
	}
	if err = errors.Join(err, undoErr, syncErr); err != nil {
		return fmt.Errorf("%w: %w", errIndexInDoubt, err)
	}
	return nil
}

// writeIntactIndex makes index.dat what intactIndex says it should be. certFileLock held.
func (c *dirStorage) writeIntactIndex() error {
	data := c.intactIndex
	return c.changeIndex(data, data, index.IndexFileHeaderSize, len(data)-index.IndexFileHeaderSize)
}

// repairIndex writes index.dat again when a change that failed may have left it damaged or with
// a record nobody knows. Otherwise it sees to the reserve, which a storage from before there was
// one, or a disk that was full, does not have. DeleteExpired calls it, so the control plane does
// every minute.
func (c *dirStorage) repairIndex() error {
	c.certFileLock.Lock()
	defer c.certFileLock.Unlock()
	if c.intactIndex == nil {
		if err := c.syncNamesAgain(); err != nil {
			return fmt.Errorf("the last change of the CA storage's index may not be on the disk: %w", err)
		}
		if info, err := c.certIndex.Stat(); err == nil {
			c.reserveSpare(info.Size())
		}
		return nil
	}
	if err := c.writeIntactIndex(); err != nil {
		return fmt.Errorf("a write to the CA storage's index failed part way, and writing it again did too; until that works, a restarted control plane may refuse to start, or have a record that was reported as not saved: %w", err)
	}
	return nil
}

// blankIndex reports whether data is an index that never held a record: an empty file, or
// the zeros an older control plane wrote before the first header.
func blankIndex(data []byte) bool {
	return len(data) == 0 || bytes.Equal(data, make([]byte, index.IndexFileHeaderSize))
}

// hasRecordFiles reports whether dir has the file of a record.
func hasRecordFiles(dir *os.Root) (bool, error) {
	entries, err := fs.ReadDir(dir.FS(), ".")
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(entries, func(e fs.DirEntry) bool {
		return e.Name() != indexName && IsStorageFile(e.Name())
	}), nil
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
	if blankIndex(data) {
		// The index is on the disk before the first record's file.
		if lost, err := hasRecordFiles(dir); err != nil {
			return nil, 0, err
		} else if lost {
			return nil, 0, errors.New("the index (index.dat) is missing or empty, but there are files of records: it was lost, and a new one would hide them")
		}
		data = make([]byte, index.IndexFileHeaderSize)
		if err := sealHeader(data, 0, secret); err != nil {
			return nil, 0, err
		}
		nf, _, err := writeIndexFile(dir, data, false)
		if nf != nil {
			f.Close()
			f = nf
		}
		if err != nil {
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
	if err := errors.Join(f.Truncate(size), f.Sync()); err != nil {
		return nil, 0, fmt.Errorf("failed to repair the index: %w", err)
	}
	return f, counter, nil
}

// finishCutRewrite is for an index whose records, all readable, are ahead of its header. By
// one, a record was rewritten in place and the write of the header after it did not happen.
// The record's previous content is gone, so the change is completed: finishCutRewrite writes the
// header and returns the open index, which may be another file than f; then f is closed. By
// more, no single stop leaves that, and the header is from an older index.
func finishCutRewrite(dir *os.Root, f *os.File, headerCounter, recordCounter uint64, secret []byte) (*os.File, error) {
	if recordCounter != headerCounter+1 {
		return nil, fmt.Errorf("record counter mismatch: the index's header has %d, its records %d", headerCounter, recordCounter)
	}
	data, err := readIndex(f)
	if err != nil {
		return nil, err
	}
	header := bytes.Clone(data[:index.IndexFileHeaderSize])
	if err := sealHeader(data, recordCounter, secret); err != nil {
		return nil, err
	}
	nf, _, err := writeIndexFile(dir, data, false)
	if nf == nil && noSpace(err) {
		// The disk that made rewriteInPlace necessary may still be full.
		nf = f
		if _, err = writeIndexAt(f, data[:index.IndexFileHeaderSize], 0); err != nil {
			_, undoErr := writeIndexAt(f, header, 0) // the next start repairs that one
			err = errors.Join(err, undoErr)
		}
		err = errors.Join(err, f.Sync())
	}
	if err != nil {
		if nf != nil && nf != f {
			nf.Close()
		}
		return nil, fmt.Errorf("failed to repair the index: %w", err)
	}
	slog.Warn("the CA storage's index had a rewritten record without the header that belongs to it; the change is completed", "record_counter", recordCounter)
	if nf != f {
		f.Close()
	}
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
	// The index that was read may not be the one on the disk yet, when the control plane before
	// this one stopped between the two. The files that one names have to outlive it.
	if _, err := syncNames(s.dir); err != nil {
		return 0, err
	}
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

package storage

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/on-keyday/kscale/ca/storage/index"
)

type ManagerID = index.ManagerID

func NewManagerID(id [16]byte) ManagerID {
	return ManagerID{Id: id}
}

type indexEntry[T any] struct {
	FileOffset int64
	Manager    index.ManagerID
	Value      T
}

const certHashContext = "kcdn-certificate-file"
const recordEncryptionContext = "kcdn-certificate-record"
const fileEncryptionContext = "kcdn-certificate-file-data"
const fileHeaderEncryptionContext = "kcdn-certificate-file-header"

var ErrExist = fmt.Errorf("key already exists")
var ErrNotExist = fmt.Errorf("no such key")
var ErrMgrID = fmt.Errorf("manager ID mismatch")

type CertMap = map[string]*indexEntry[index.CertIndex]
type KeyPairMap = map[string]*indexEntry[index.KeyPairIndex]
type PrivateKey = map[string]*indexEntry[index.PrivateKeyIndex]

type MapPerManager[T any] map[index.ManagerID]map[string]*indexEntry[T]

func (c *MapPerManager[T]) Add(mgrID ManagerID, name string, entry *indexEntry[T]) {
	if *c == nil {
		*c = make(MapPerManager[T])
	}
	if (*c)[mgrID] == nil {
		(*c)[mgrID] = make(map[string]*indexEntry[T])
	}
	(*c)[mgrID][name] = entry
}

func (c *MapPerManager[T]) Get(mgrID ManagerID, name string) (*indexEntry[T], bool) {
	if items, ok := (*c)[mgrID]; ok {
		entry, ok := items[name]
		return entry, ok
	}
	return nil, false
}

func (c *MapPerManager[T]) Delete(mgrID ManagerID, name string) {
	if items, ok := (*c)[mgrID]; ok {
		delete(items, name)
	}
}

func (c *MapPerManager[T]) GetCount(mgrID ManagerID) uint64 {
	if items, ok := (*c)[mgrID]; ok {
		return uint64(len(items))
	}
	return 0
}

func (c *MapPerManager[T]) List(mgrID ManagerID) []T {
	if items, ok := (*c)[mgrID]; ok {
		var result []T
		for _, entry := range items {
			result = append(result, entry.Value)
		}
		return result
	}
	return nil
}

type CertMapPerManager = MapPerManager[index.CertIndex]
type KeyPairMapPerManager = MapPerManager[index.KeyPairIndex]
type PrivateKeyMapPerManager = MapPerManager[index.PrivateKeyIndex]
type BlobMapPerManager = MapPerManager[index.BlobIndex]

/*
type CertMapPerManager map[index.ManagerID]CertMap

func (c *CertMapPerManager) AddCertificate(mgrID ManagerID, name string, entry *indexEntry[index.CertIndex]) {
	if *c == nil {
		*c = make(CertMapPerManager)
	}
	if (*c)[mgrID] == nil {
		(*c)[mgrID] = make(CertMap)
	}
	(*c)[mgrID][name] = entry
}

func (c *CertMapPerManager) GetCertificateIndex(mgrID ManagerID, name string) (*indexEntry[index.CertIndex], bool) {
	if certs, ok := (*c)[mgrID]; ok {
		entry, ok := certs[name]
		return entry, ok
	}
	return nil, false
}

func (c *CertMapPerManager) DeleteCertificate(mgrID ManagerID, name string) {
	if certs, ok := (*c)[mgrID]; ok {
		delete(certs, name)
	}
}

func (c *CertMapPerManager) GetCertificateCount(mgrID ManagerID) uint64 {
	if certs, ok := (*c)[mgrID]; ok {
		return uint64(len(certs))
	}
	return 0
}

func (c *CertMapPerManager) ListCertificates(mgrID ManagerID) []index.CertIndex {
	if certs, ok := (*c)[mgrID]; ok {
		var result []index.CertIndex
		for _, entry := range certs {
			result = append(result, entry.Value)
		}
		return result
	}
	return nil
}

type KeyPairMapPerManager map[index.ManagerID]KeyPairMap

func (k *KeyPairMapPerManager) AddKeyPair(mgrID ManagerID, name string, entry *indexEntry[index.KeyPairIndex]) {
	if *k == nil {
		*k = make(KeyPairMapPerManager)
	}
	if (*k)[mgrID] == nil {
		(*k)[mgrID] = make(KeyPairMap)
	}
	(*k)[mgrID][name] = entry
}

func (k *KeyPairMapPerManager) DeleteKeyPair(mgrID ManagerID, name string) {
	if keypairs, ok := (*k)[mgrID]; ok {
		delete(keypairs, name)
	}
}

func (k *KeyPairMapPerManager) GetKeyPairIndex(mgrID ManagerID, name string) (*indexEntry[index.KeyPairIndex], bool) {
	if keypairs, ok := (*k)[mgrID]; ok {
		entry, ok := keypairs[name]
		return entry, ok
	}
	return nil, false
}

func (k *KeyPairMapPerManager) ListKeyPairs(mgrID ManagerID) []index.KeyPairIndex {
	if keypairs, ok := (*k)[mgrID]; ok {
		var result []index.KeyPairIndex
		for _, entry := range keypairs {
			result = append(result, entry.Value)
		}
		return result
	}
	return nil
}

func (k *KeyPairMapPerManager) GetKeyPairCount(mgrID ManagerID) uint64 {
	if keypairs, ok := (*k)[mgrID]; ok {
		return uint64(len(keypairs))
	}
	return 0
}
*/

type dirStorage struct {
	dir          *os.Root
	certFileLock sync.Locker
	certIndex    *os.File
	// intactIndex, when not nil, is the index, and certIndex perhaps a damaged copy of it
	// (rewriteInPlace) or one with a record too many (addToIndex). Under certFileLock.
	intactIndex []byte
	// spareUsable says that the file indexTempName is not index.dat on the disk either, so
	// that the next index may be written over it. Under certFileLock.
	spareUsable bool
	fileCounter uint64
	now         func() time.Time
	// certRetention keeps a certificate record this long past its NotAfter, in the loader
	// and in DeleteExpired. See DirStorageOptions.
	certRetention time.Duration
	// staleCerts are the certificate records the loader skipped because they had expired
	// past the retention but were never revoked on disk (the prune did not run, or the
	// retention was lowered since). The next DeleteExpired revokes them in place, so a
	// later, longer retention cannot load them again. Under certMapLock.
	staleCerts []indexEntry[index.CertIndex]

	certMapLock      sync.RWMutex
	certs            CertMapPerManager
	keypairs         KeyPairMapPerManager
	privKeys         PrivateKeyMapPerManager
	blobs            BlobMapPerManager
	storageMasterKey []byte
	// revokedBlobs are the records the next SaveBlob of their name writes to. Under certMapLock.
	revokedBlobs revokedRecords

	recordCounter uint64
	// highestSerials is, per manager, the highest serial any certificate or key pair
	// record has held, revoked and expired records included. Under certMapLock.
	highestSerials serialsPerManager
}

// revokedRecords has the offset of the last record of each blob name whose last record is a
// revoked one. A blob that comes and goes under one name (the CA's record of a replaced
// certificate does with every replacement) uses that record again: an index that got a new one
// each time would grow without end, and every change writes all of it. Blobs only: the
// other kinds seldom come back.
type revokedRecords map[blobName]int64

type blobName struct {
	manager index.ManagerID
	name    string
}

// serialsPerManager keeps the highest serial seen per manager.
type serialsPerManager map[index.ManagerID]SerialNumber

func (m serialsPerManager) note(mgrID index.ManagerID, sn SerialNumber) {
	if cur, ok := m[mgrID]; !ok || bytes.Compare(sn.Serial[:], cur.Serial[:]) > 0 {
		m[mgrID] = sn
	}
}

// HighestSerial returns the highest serial a certificate or key pair record of mgrID has
// held, revoked and expired records included, and whether there was any. It covers what
// this index has recorded since it was created: a migration copies only the live records.
func (s *dirStorage) HighestSerial(mgrID ManagerID) (SerialNumber, bool) {
	s.certMapLock.RLock()
	defer s.certMapLock.RUnlock()
	sn, ok := s.highestSerials[mgrID]
	return sn, ok
}

func (s *dirStorage) Close() error {
	s.certIndex.Close()
	s.dir.Close()
	clear(s.certs)
	clear(s.keypairs)
	clear(s.storageMasterKey)
	s.storageMasterKey = nil
	return nil
}

func (s *dirStorage) ExpiredCertRetention() time.Duration {
	return s.certRetention
}

func (s *dirStorage) GetRecordCounter() uint64 {
	s.certMapLock.RLock()
	defer s.certMapLock.RUnlock()
	return s.recordCounter
}

// DirStorageOptions are the optional settings of a directory storage.
type DirStorageOptions struct {
	// ExpiredCertRetention keeps a certificate record (IndexKind_Cert only) this long past
	// its NotAfter: the index loader still loads it and DeleteExpired still keeps it. The
	// CA renews an expired certificate only while its record is still there (see
	// ca.CA.ExpiredRenewWindow), so this must be at least that window. 0 drops a record
	// once it has expired, as the storage always did. Key pairs, private keys and blobs
	// are not affected.
	ExpiredCertRetention time.Duration
}

func NewDirStorage(path string, now func() time.Time, storageMasterSecret []byte) (CertificateStorage, error) {
	return NewDirStorageWithOptions(path, now, storageMasterSecret, DirStorageOptions{})
}

func NewDirStorageWithOptions(path string, now func() time.Time, storageMasterSecret []byte, opts DirStorageOptions) (CertificateStorage, error) {
	if opts.ExpiredCertRetention < 0 {
		return nil, fmt.Errorf("expired certificate retention must not be negative, got %v", opts.ExpiredCertRetention)
	}
	dir, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	certIndexFile, recordCounter, err := openIndex(dir, storageMasterSecret)
	if err != nil {
		dir.Close()
		return nil, err
	}
	storage := &dirStorage{
		dir:              dir,
		certIndex:        certIndexFile,
		certFileLock:     &sync.Mutex{},
		now:              now,
		certRetention:    opts.ExpiredCertRetention,
		storageMasterKey: storageMasterSecret,
	}
	storage.highestSerials = make(serialsPerManager)
	storage.revokedBlobs = make(revokedRecords)
	certs, keypairs, privKeys, blobs, staleCerts, maxIndex, maxRecordCounter, entryCount, err := loadIndex(certIndexFile, storage.storageMasterKey, now(), opts.ExpiredCertRetention, storage.highestSerials, storage.revokedBlobs)
	if err != nil {
		certIndexFile.Close()
		dir.Close()
		return nil, err
	}
	if entryCount != 0 && recordCounter < maxRecordCounter {
		if storage.certIndex, err = finishCutRewrite(dir, certIndexFile, recordCounter, maxRecordCounter, storageMasterSecret); err != nil {
			certIndexFile.Close()
			dir.Close()
			return nil, err
		}
		recordCounter = maxRecordCounter
	}
	storage.certs = certs
	storage.staleCerts = staleCerts
	storage.keypairs = keypairs
	storage.privKeys = privKeys
	storage.blobs = blobs
	storage.fileCounter = maxIndex
	storage.recordCounter = recordCounter
	// The control plane before this one may have stopped before it synced the names. If this
	// fails, repairIndex tries again, and a change before that makes a new file.
	storage.spareUsable, _ = syncNames(dir)
	return storage, nil
}

func readHeaderAndDecrypt(file *os.File, offset int64, baseKey []byte) (_ *index.Index, _ uint64, _ index.ManagerID, originalData []byte, _ error) {
	var recordHeader [index.RecordHeaderSize]byte
	n, err := file.ReadAt(recordHeader[:], offset)
	if err != nil {
		if err == io.EOF && n != 0 {
			return nil, 0, index.ManagerID{}, nil, fmt.Errorf("incomplete record header")
		}
		return nil, 0, index.ManagerID{}, nil, err
	}
	if n != len(recordHeader) {
		return nil, 0, index.ManagerID{}, nil, fmt.Errorf("failed to read full record header")
	}
	hdr := &index.RecordHeaderWithNonce{}
	err = hdr.DecodeExact(recordHeader[:n])
	if err != nil {
		return nil, 0, index.ManagerID{}, nil, err
	}
	recBuf := make([]byte, hdr.Header.IndexLen)
	n, err = file.ReadAt(recBuf, offset+int64(n))
	if err != nil {
		return nil, 0, index.ManagerID{}, nil, err
	}
	if int64(n) != int64(hdr.Header.IndexLen) {
		return nil, 0, index.ManagerID{}, nil, fmt.Errorf("incomplete record")
	}
	// decrypt index
	key := DeriveKey(hdr.Header.KeyMaterial, recordEncryptionForManagerContext(hdr.Header.ManagerID), baseKey)
	block, err := aes.NewCipher(key[:32])
	if err != nil {
		return nil, 0, index.ManagerID{}, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, 0, index.ManagerID{}, nil, err
	}
	headerBuf := hdr.MustEncode()
	headerBuf = append(headerBuf, binary.BigEndian.AppendUint64([]byte{}, uint64(offset))...)
	decrypted, err := gcm.Open(nil, hdr.Nonce.Nonce[:], recBuf, headerBuf)
	if err != nil {
		return nil, 0, index.ManagerID{}, nil, err
	}
	rec := &index.Index{}
	err = rec.DecodeExact(decrypted)
	if err != nil {
		return nil, 0, index.ManagerID{}, nil, err
	}
	if rec.Kind != index.IndexKind_Cert && rec.Kind != index.IndexKind_Keypair && rec.Kind != index.IndexKind_Priv && rec.Kind != index.IndexKind_Blob {
		return nil, 0, index.ManagerID{}, nil, fmt.Errorf("unsupported index kind: %d", rec.Kind)
	}
	return rec, rec.RecordCounter, hdr.Header.ManagerID, append(recordHeader[:], recBuf...), nil
}

type encoder interface {
	Write(io.Writer) error
}

func recordEncryptionForManagerContext(mgrID index.ManagerID) string {
	return string(mgrID.Id[:]) + recordEncryptionContext
}

func packRecord(idx encoder, kind index.IndexKind, baseKey []byte, mgrID index.ManagerID, file_offset uint64, record_counter uint64) ([]byte, error) {
	buf := &bytes.Buffer{}
	buf.Write(binary.BigEndian.AppendUint64([]byte{}, record_counter))
	buf.Write([]byte{byte(kind)})
	err := idx.Write(buf)
	if err != nil {
		return nil, err
	}
	rec := &index.Record{}
	rec.Header.Header.ManagerID = mgrID
	var keyMaterial [8]byte
	_, err = io.ReadFull(rand.Reader, keyMaterial[:])
	if err != nil {
		return nil, err
	}
	rec.Header.Header.KeyMaterial = binary.BigEndian.Uint64(keyMaterial[:])
	key := DeriveKey(rec.Header.Header.KeyMaterial, recordEncryptionForManagerContext(mgrID), baseKey)
	block, err := aes.NewCipher(key[:32])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	var nonce [12]byte
	_, err = io.ReadFull(rand.Reader, nonce[:])
	if err != nil {
		return nil, err
	}
	certIndex := buf.Bytes()
	recLen := uint16(len(certIndex) + gcm.Overhead())
	rec.Header.Header.IndexLen = recLen
	rec.Header.Nonce.Nonce = nonce
	headerBuf := rec.Header.MustEncode()
	headerBuf = append(headerBuf, binary.BigEndian.AppendUint64([]byte{}, file_offset)...)
	encIndex := gcm.Seal(nil, nonce[:], certIndex, headerBuf)
	rec.Index = encIndex
	encodedRec, err := rec.Encode()
	if err != nil {
		return nil, err
	}
	return encodedRec, nil
}

// if this fail, its fatal
func RenameDir(storage CertificateStorage, newPath string) error {
	dirStorage, ok := storage.(*dirStorage)
	if !ok {
		return errors.New("expected dirStorage type for swap")
	}
	dirStorage.certFileLock.Lock()
	defer dirStorage.certFileLock.Unlock()
	err := dirStorage.certIndex.Close()
	if err != nil {
		return err
	}
	err = dirStorage.dir.Close()
	if err != nil {
		return err
	}
	err = os.Rename(dirStorage.dir.Name(), newPath)
	if err != nil {
		return err
	}
	dir, err := os.OpenRoot(newPath)
	if err != nil {
		return err
	}
	dirStorage.dir = dir
	certIndexFile, err := dir.OpenFile("index.dat", os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	dirStorage.certIndex = certIndexFile
	return nil
}

func MigrateDirStorage(oldStorage CertificateStorage, newPath string, newKey []byte, now func() time.Time) (_ CertificateStorage, err error) {
	old, ok := oldStorage.(*dirStorage)
	if !ok {
		return nil, errors.New("expected dirStorage type for migration")
	}

	// Migrate the index
	certs := old.certs
	keypairs := old.keypairs
	if newKey == nil {
		copyOfKey := make([]byte, len(old.storageMasterKey))
		copy(copyOfKey, old.storageMasterKey)
		newKey = copyOfKey
	}

	// The new storage keeps the old one's retention, or its first DeleteExpired would drop
	// the expired records the old one was keeping.
	newStorage, err := NewDirStorageWithOptions(newPath, now, newKey, DirStorageOptions{ExpiredCertRetention: old.certRetention})
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			newStorage.Close()
		}
	}()
	newS := newStorage.(*dirStorage)

	var wg sync.WaitGroup

	errs := make(chan error, 1)
	deadline := now()

	for _, certsMap := range certs {
		for name, entry := range certsMap {
			if isGarbageRecord(&entry.Value.Common, deadline.Add(-old.certRetention)) {
				continue // skip garbage records
			}
			wg.Add(1)
			go func(name string, entry *indexEntry[index.CertIndex]) {
				defer wg.Done()
				certData, err := old.LoadCertificate(entry.Manager, name)
				if err != nil {
					errs <- err
					return
				}
				notBefore := time.Unix(int64(entry.Value.Common.NotBefore.Seconds), 0)
				notAfter := time.Unix(int64(entry.Value.Common.NotAfter.Seconds), 0)
				err = newS.SaveCertificate(entry.Manager, name, entry.Value.SerialNumber, ValidityInfo{NotBefore: notBefore, NotAfter: notAfter}, certData)
				if err != nil {
					errs <- err
				}
			}(name, entry)
		}
	}

	for _, kpMap := range keypairs {
		for name, entry := range kpMap {
			if isGarbageRecord(&entry.Value.Cert.Common, deadline) {
				continue // skip garbage records
			}
			wg.Add(1)
			go func(name string, entry *indexEntry[index.KeyPairIndex]) {
				defer wg.Done()
				priv, certData, err := old.LoadKeyPair(entry.Manager, name)
				if err != nil {
					errs <- err
					return
				}
				notBefore := time.Unix(int64(entry.Value.Cert.Common.NotBefore.Seconds), 0)
				notAfter := time.Unix(int64(entry.Value.Cert.Common.NotAfter.Seconds), 0)
				err = newS.SaveKeyPair(entry.Manager, name, entry.Value.Cert.SerialNumber, ValidityInfo{NotBefore: notBefore, NotAfter: notAfter}, priv, certData)
				if err != nil {
					errs <- err
				}
			}(name, entry)
		}
	}

	for _, privMap := range old.privKeys {
		for name, entry := range privMap {
			wg.Add(1)
			go func(name string, entry *indexEntry[index.PrivateKeyIndex]) {
				defer wg.Done()
				priv, err := old.LoadPrivateKey(entry.Manager, name)
				if err != nil {
					errs <- err
					return
				}
				notBefore := time.Unix(int64(entry.Value.Common.NotBefore.Seconds), 0)
				notAfter := time.Unix(int64(entry.Value.Common.NotAfter.Seconds), 0)
				err = newS.SavePrivateKey(entry.Manager, name, ValidityInfo{NotBefore: notBefore, NotAfter: notAfter}, priv)
				if err != nil {
					errs <- err
				}
			}(name, entry)
		}
	}

	for _, blobMap := range old.blobs {
		for name, entry := range blobMap {
			wg.Add(1)
			go func(name string, entry *indexEntry[index.BlobIndex]) {
				defer wg.Done()
				blobData, err := old.LoadBlob(entry.Manager, name)
				if err != nil {
					errs <- err
					return
				}
				notBefore := time.Unix(int64(entry.Value.Common.NotBefore.Seconds), 0)
				notAfter := time.Unix(int64(entry.Value.Common.NotAfter.Seconds), 0)
				err = newS.SaveBlob(entry.Manager, name, ValidityInfo{NotBefore: notBefore, NotAfter: notAfter}, blobData)
				if err != nil {
					errs <- err
				}
			}(name, entry)
		}
	}

	go func() {
		wg.Wait()
		close(errs)
	}()

	var errList []error
	for err := range errs {
		errList = append(errList, err)
	}
	if len(errList) > 0 {
		return nil, fmt.Errorf("errors occurred during migration: %w", errors.Join(errList...))
	}
	return newStorage, nil
}

func isGarbageRecord(c *index.IndexCommonInfo, now time.Time) bool {
	if c.Revoked() {
		return true
	}
	return (&ValidityInfo{
		NotBefore: time.Unix(int64(c.NotBefore.Seconds), 0),
		NotAfter:  time.Unix(int64(c.NotAfter.Seconds), 0),
	}).Expired(now)
}

// revokeStaleCerts revokes, in place, the certificate records the loader skipped as expired
// past the retention (see staleCerts), and removes their files. A file is kept when a loaded
// record points at it too. certMapLock held.
func (c *dirStorage) revokeStaleCerts() error {
	if len(c.staleCerts) == 0 {
		return nil
	}
	inUse := func(ptr uint64) bool {
		for _, m := range c.certs {
			for _, e := range m {
				if e.Value.Pointer.Pointer == ptr {
					return true
				}
			}
		}
		for _, m := range c.keypairs {
			for _, e := range m {
				if e.Value.Cert.Pointer.Pointer == ptr {
					return true
				}
			}
		}
		for _, m := range c.privKeys {
			for _, e := range m {
				if e.Value.Pointer.Pointer == ptr {
					return true
				}
			}
		}
		for _, m := range c.blobs {
			for _, e := range m {
				if e.Value.Pointer.Pointer == ptr {
					return true
				}
			}
		}
		return false
	}
	var recs []indexRecord
	for i := range c.staleCerts {
		e := &c.staleCerts[i]
		e.Value.Common.SetRevoked(true)
		recs = append(recs, indexRecord{e.FileOffset, &e.Value, index.IndexKind_Cert, e.Manager})
	}
	if err := c.rewriteIndex(recs...); err != nil {
		return err
	}
	for _, e := range c.staleCerts {
		if ptr := e.Value.Pointer.Pointer; !inUse(ptr) {
			c.dir.Remove(fileName(ptr))
		}
	}
	c.staleCerts = nil
	return nil
}

// expiredRecord is a record to revoke because it has expired, the number of its file, and what
// takes it out of the storage's maps.
type expiredRecord struct {
	revoked indexRecord
	file    uint64
	forget  func()
}

// expiredRecords lists the records in entries, of the given kind, whose validity ended before at.
func expiredRecords[T any](entries MapPerManager[T], kind index.IndexKind, at time.Time, content func(*T) (uint64, *index.IndexCommonInfo)) []expiredRecord {
	var out []expiredRecord
	for mgrID, m := range entries {
		for name, e := range m {
			value := e.Value // a copy: the record counts until the revoked one is written
			file, common := content(&value)
			validity := ValidityInfo{NotAfter: time.Unix(int64(common.NotAfter.Seconds), 0)}
			if !validity.Expired(at) {
				continue
			}
			common.SetRevoked(true)
			var x any = &value
			out = append(out, expiredRecord{
				revoked: indexRecord{e.FileOffset, x.(encoder), kind, mgrID},
				file:    file,
				forget:  func() { entries.Delete(mgrID, name) },
			})
		}
	}
	return out
}

// revokeExpired revokes the records in expired with one write of the index, all or none, and
// removes their files. The write takes as long for one record as for all of them, and nobody
// can use the storage meanwhile. certMapLock held.
func (c *dirStorage) revokeExpired(expired []expiredRecord) error {
	if len(expired) == 0 {
		return nil
	}
	var recs []indexRecord
	for _, e := range expired {
		recs = append(recs, e.revoked)
	}
	if err := c.rewriteIndex(recs...); err != nil {
		return err
	}
	for _, e := range expired {
		c.dir.Remove(fileName(e.file))
		e.forget()
	}
	return nil
}

// loadIndex reads every record of the index file. A certificate record is kept until
// certRetention past its NotAfter (see DirStorageOptions); every other kind until its NotAfter.
// serials receives the highest serial of every certificate and key pair record, the
// records it does not keep included, and revoked the revoked blob records to use again.
func loadIndex(certIndexFile *os.File, baseKey []byte, now time.Time, certRetention time.Duration, serials serialsPerManager, revoked revokedRecords) (CertMapPerManager, KeyPairMapPerManager, PrivateKeyMapPerManager, BlobMapPerManager, []indexEntry[index.CertIndex], uint64, uint64, uint64, error) {
	var staleCerts []indexEntry[index.CertIndex]
	var offset int64 = index.IndexFileHeaderSize
	certs := make(CertMapPerManager)
	keypairs := make(KeyPairMapPerManager)
	privKeys := make(PrivateKeyMapPerManager)
	blobs := make(BlobMapPerManager)
	maxID := uint64(0)
	recordCounter := uint64(0)
	commitCount := uint64(0)
	for {
		entryOffset := offset
		loaded, recordC, mgrID, recBuf, err := readHeaderAndDecrypt(certIndexFile, offset, baseKey)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, nil, nil, nil, nil, 0, 0, 0, fmt.Errorf("record at offset %d of the index: %w", offset, err)
		}
		commitCount++
		offset += int64(len(recBuf))
		if recordC > recordCounter {
			recordCounter = recordC
		}
		// Every record's file number counts toward the next one, the skipped ones too: an
		// expired record that was never pruned still has its file, and handing its number
		// out again would overwrite it.
		var ptr uint64
		if rec := loaded.Cert(); rec != nil {
			ptr = rec.Pointer.Pointer
			serials.note(mgrID, rec.SerialNumber)
			name := string(rec.Name.Name)
			if isGarbageRecord(&rec.Common, now.Add(-certRetention)) {
				// The last record of a name is its current state: records are appended in
				// creation order, a renewal rewrites its record in place, and a new record
				// for a name is only created while the name has none loaded. So a garbage
				// record also hides an earlier one of the same name. Without this, an
				// earlier record that was already garbage when the later one was created
				// could load again once the retention is raised, and bring back a name
				// that was revoked since.
				certs.Delete(mgrID, name)
				if !rec.Common.Revoked() {
					staleCerts = append(staleCerts, indexEntry[index.CertIndex]{FileOffset: entryOffset, Manager: mgrID, Value: *rec})
				}
			} else {
				certs.Add(mgrID, name, &indexEntry[index.CertIndex]{
					FileOffset: entryOffset,
					Manager:    mgrID,
					Value:      *rec,
				})
			}
		} else if kp := loaded.KeyPair(); kp != nil {
			ptr = kp.Cert.Pointer.Pointer
			serials.note(mgrID, kp.Cert.SerialNumber)
			if !isGarbageRecord(&kp.Cert.Common, now) {
				keypairs.Add(mgrID, string(kp.Cert.Name.Name), &indexEntry[index.KeyPairIndex]{
					FileOffset: entryOffset,
					Manager:    mgrID,
					Value:      *kp,
				})
			}
		} else if pk := loaded.Priv(); pk != nil {
			ptr = pk.Pointer.Pointer
			if !isGarbageRecord(&pk.Common, now) {
				privKeys.Add(mgrID, string(pk.Name.Name), &indexEntry[index.PrivateKeyIndex]{
					FileOffset: entryOffset,
					Manager:    mgrID,
					Value:      *pk,
				})
			}
		} else if blob := loaded.Blob(); blob != nil {
			ptr = blob.Pointer.Pointer
			if key := (blobName{mgrID, string(blob.Name.Name)}); blob.Common.Revoked() {
				revoked[key] = entryOffset
			} else {
				delete(revoked, key)
			}
			if !isGarbageRecord(&blob.Common, now) {
				blobs.Add(mgrID, string(blob.Name.Name), &indexEntry[index.BlobIndex]{
					FileOffset: entryOffset,
					Manager:    mgrID,
					Value:      *blob,
				})
			}
		} else {
			return nil, nil, nil, nil, nil, 0, 0, 0, fmt.Errorf("unknown index kind")
		}
		if ptr >= maxID {
			maxID = ptr + 1
		}
	}
	return certs, keypairs, privKeys, blobs, staleCerts, maxID, recordCounter, commitCount, nil
}

// commitIndex and rewriteIndex take the next record counter and give it back when the write
// fails. Keeping it raised made the CA save a state with a counter the index header never
// reached, and the control plane then refused to start because the storage looked older
// than the state. Given back, a failed write that never reached the disk leaves both at
// the old value; one that may have reached it (errIndexInDoubt) can leave the storage ahead,
// which the CA accepts, with the warning at the next start. Rolling back to a control plane
// from before this policy refuses that storage; restoring both files from one backup is the
// way back.

// commitIndex appends the record of idx to the index and returns its offset.
func (c *dirStorage) commitIndex(idx encoder, kind index.IndexKind, mgrID index.ManagerID) (offset int64, err error) {
	c.certFileLock.Lock()
	defer c.certFileLock.Unlock()
	data, err := c.currentIndex()
	if err != nil {
		return 0, err
	}
	offset = int64(len(data))
	counter := c.recordCounter + 1 // the first state is 0
	rec, err := packRecord(idx, kind, c.storageMasterKey, mgrID, uint64(offset), counter)
	if err != nil {
		return 0, err
	}
	if err := c.addToIndex(data, slices.Concat(data, rec), counter); err != nil {
		return 0, err
	}
	c.recordCounter = counter
	return offset, nil
}

// indexRecord is what to write as the record at offset, which has the same length.
type indexRecord struct {
	offset int64
	idx    encoder
	kind   index.IndexKind
	mgrID  index.ManagerID
}

// rewriteIndex replaces the records in recs, all with one write.
func (c *dirStorage) rewriteIndex(recs ...indexRecord) error {
	return c.replaceRecords(recs, func(old, data []byte, counter uint64, offset int64, n int) error {
		if err := sealHeader(data, counter, c.storageMasterKey); err != nil {
			return err
		}
		return c.changeIndex(old, data, offset, n)
	})
}

// reuseRecord is rewriteIndex for a new record in place of a revoked one. As with an
// appended one, the index before it is put back when the write is left in doubt: the storage
// goes on without the record, and would never revoke what a restart then finds.
func (c *dirStorage) reuseRecord(rec indexRecord) error {
	return c.replaceRecords([]indexRecord{rec}, func(old, data []byte, counter uint64, _ int64, _ int) error {
		return c.addToIndex(old, data, counter)
	})
}

// replaceRecords puts recs in the index and has write write it: data, which was old, for
// counter. They differ within the n bytes at offset. All of recs get the same counter: the
// repair of a cut write takes records that are ahead of the header by one (finishCutRewrite).
func (c *dirStorage) replaceRecords(recs []indexRecord, write func(old, data []byte, counter uint64, offset int64, n int) error) error {
	c.certFileLock.Lock()
	defer c.certFileLock.Unlock()
	old, err := c.currentIndex()
	if err != nil {
		return err
	}
	data := bytes.Clone(old)
	counter := c.recordCounter + 1
	start, end := int64(len(data)), int64(0)
	for _, r := range recs {
		rec, err := packRecord(r.idx, r.kind, c.storageMasterKey, r.mgrID, uint64(r.offset), counter)
		if err != nil {
			return err
		}
		recEnd := r.offset + int64(len(rec))
		if r.offset < index.IndexFileHeaderSize || recEnd > int64(len(data)) {
			return fmt.Errorf("the index has no record at offset %d", r.offset)
		}
		if have := int(binary.BigEndian.Uint16(data[r.offset:])) + index.RecordHeaderSize; have != len(rec) {
			return fmt.Errorf("data size mismatch: %d vs %d", have, len(rec))
		}
		copy(data[r.offset:], rec)
		start, end = min(start, r.offset), max(end, recEnd)
	}
	if err := write(old, data, counter, start, int(end-start)); err != nil {
		return err
	}
	c.recordCounter = counter
	return nil
}

func fileName(fileNumber uint64) string {
	return fmt.Sprintf("file_%d", fileNumber)
}

func fileEncryptionForManagerContext(mgrID index.ManagerID, kind index.IndexKind) string {
	return string(mgrID.Id[:]) + fileEncryptionContext + kind.String()
}

// The index names a record's file by number and holds the hash of its content. A save and an
// update both write a file of a new number, and the index only after it is on disk. So a
// record never names a file that is cut or half replaced: a stop before the index write leaves
// the previous content. An update used to rewrite the file in place (O_TRUNC), and a stop in
// the middle left a record that could neither be read nor restored from a backup.
//
// The index is replaced as a whole too (index_file.go). A stop between the content and the
// index leaves a file no record names: RemoveUnreferencedFiles.

// writeContent writes data, encrypted, as the file fileNumber, which no record may name yet.
func (c *dirStorage) writeContent(fileNumber uint64, kind index.IndexKind, mgrID index.ManagerID, data []byte) (err error) {
	fileEncKey := DeriveKey(fileNumber, fileEncryptionForManagerContext(mgrID, kind), c.storageMasterKey)
	data, err = EncryptAESGCM(data, fileEncKey[:32])
	if err != nil {
		return err
	}
	// Truncated, not O_EXCL: the number is above every one in the index, but a file that an
	// interrupted save left may have it.
	name := fileName(fileNumber)
	file, err := c.dir.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			c.dir.Remove(name)
		}
	}()
	if err := writeTemp(file, data); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	_, err = syncNames(c.dir)
	return err
}

// dropContent removes the file fileNumber after the write of the record that was to name it
// failed with err, unless the record may be on disk all the same.
func (c *dirStorage) dropContent(fileNumber uint64, err error) {
	if !errors.Is(err, errIndexInDoubt) {
		c.dir.Remove(fileName(fileNumber))
	}
}

// saveContent writes the file of a new record, then the record: over a revoked one of the
// same name if there is one to use again (revokedRecords), else at the end of the index.
func (c *dirStorage) saveContent(fileNumber uint64, idx encoder, kind index.IndexKind, mgrID index.ManagerID, name string, data []byte) (int64, error) {
	if err := c.writeContent(fileNumber, kind, mgrID, data); err != nil {
		return 0, err
	}
	key := blobName{mgrID, name}
	offset, reuse := c.revokedBlobs[key]
	reuse = reuse && kind == index.IndexKind_Blob
	var err error
	if reuse {
		err = c.reuseRecord(indexRecord{offset, idx, kind, mgrID})
	} else {
		offset, err = c.commitIndex(idx, kind, mgrID)
	}
	if err != nil {
		c.dropContent(fileNumber, err)
		return 0, err
	}
	if reuse {
		delete(c.revokedBlobs, key)
	}
	return offset, nil
}

// updateContent writes data as the file fileNumber, points the record at offset to it, and
// removes the record's previous file. When the write of the record leaves in doubt which of
// the two the record on disk names, both stay.
func (c *dirStorage) updateContent(previous, fileNumber uint64, offset int64, index encoder, kind index.IndexKind, mgrID index.ManagerID, data []byte, update func()) error {
	if err := c.writeContent(fileNumber, kind, mgrID, data); err != nil {
		return err
	}
	if err := c.rewriteIndex(indexRecord{offset, index, kind, mgrID}); err != nil {
		c.dropContent(fileNumber, err)
		return err
	}
	update()
	c.dir.Remove(fileName(previous))
	return nil
}

func (c *dirStorage) loadContent(fileNumber uint64, mgrID index.ManagerID, kind index.IndexKind) ([]byte, error) {
	certFileName := fileName(fileNumber)
	data, err := c.dir.ReadFile(certFileName)
	if err != nil {
		return nil, err
	}
	fileEncKey := DeriveKey(fileNumber, fileEncryptionForManagerContext(mgrID, kind), c.storageMasterKey)
	data, err = DecryptAESGCM(data, fileEncKey[:32])
	if err != nil {
		return nil, err
	}
	return data, nil
}

type dummyLocker struct{}

func (d *dummyLocker) Lock()   {}
func (d *dummyLocker) Unlock() {}

func save[T any](c *dirStorage, locker sync.Locker, mgrMaps MapPerManager[T], kind index.IndexKind, id ManagerID, name string, valid ValidityInfo, data []byte, generate func(now time.Time, fileNumber uint64, hashKey []byte) (*T, error)) error {
	if !valid.Consistent() {
		return fmt.Errorf("invalid validity period")
	}
	locker.Lock()
	defer locker.Unlock()
	if _, exists := mgrMaps.Get(id, name); exists {
		return fmt.Errorf("%w: certificate with name %s already exists", ErrExist, name)
	}
	now := c.now()
	fileNumber := c.fileCounter
	c.fileCounter++
	hashkey := DeriveKey(fileNumber, certHashContext, c.storageMasterKey)
	indexInfo, err := generate(now, fileNumber, hashkey)
	if err != nil {
		return err
	}
	var x any = indexInfo
	entryOffset, err := c.saveContent(fileNumber, x.(encoder), kind, id, name, data)
	if err != nil {
		return err
	}
	mgrMaps.Add(id, name, &indexEntry[T]{
		FileOffset: entryOffset,
		Manager:    id,
		Value:      *indexInfo,
	})
	return nil
}

func update[T any](c *dirStorage, locker sync.Locker, mgrMaps MapPerManager[T], kind index.IndexKind, id ManagerID, name string, valid ValidityInfo, data []byte, getPointer func(entry *indexEntry[T]) uint64, generate func(now time.Time, fileNumber uint64, hashKey []byte) (*T, error)) error {
	if !valid.Consistent() {
		return fmt.Errorf("invalid validity period")
	}
	locker.Lock()
	defer locker.Unlock()
	entry, exists := mgrMaps.Get(id, name)
	if !exists {
		return fmt.Errorf("%w: certificate with name %s does not exist", ErrNotExist, name)
	}
	previous := getPointer(entry)
	fileNumber := c.fileCounter
	c.fileCounter++
	hashkey := DeriveKey(fileNumber, certHashContext, c.storageMasterKey)
	certIndex, err := generate(c.now(), fileNumber, hashkey)
	if err != nil {
		return err
	}
	var x any = certIndex
	return c.updateContent(previous, fileNumber, entry.FileOffset, x.(encoder), kind, id, data, func() {
		entry.Value = *certIndex
	})
}

func deleteInternal[T any](c *dirStorage, mgrMaps MapPerManager[T], kind index.IndexKind, id ManagerID, name string, entry *indexEntry[T], getPointerAndRevoke func(entry *indexEntry[T]) uint64) error {
	ptr := getPointerAndRevoke(entry)
	certFileName := fmt.Sprintf("file_%d", ptr)
	var x any = &entry.Value
	err := c.rewriteIndex(indexRecord{entry.FileOffset, x.(encoder), kind, id})
	if err != nil {
		return err
	}
	c.dir.Remove(certFileName)
	mgrMaps.Delete(id, name)
	if kind == index.IndexKind_Blob {
		c.revokedBlobs[blobName{id, name}] = entry.FileOffset
	}
	return nil
}

func deleteLock[T any](c *dirStorage, locker sync.Locker, mgrMaps MapPerManager[T], kind index.IndexKind, id ManagerID, name string, getPointerAndRevoke func(entry *indexEntry[T]) uint64) error {
	locker.Lock()
	defer locker.Unlock()
	entry, exists := mgrMaps.Get(id, name)
	if !exists {
		return fmt.Errorf("%w: certificate with name %s does not exist", ErrNotExist, name)
	}
	return deleteInternal(c, mgrMaps, kind, id, name, entry, getPointerAndRevoke)
}

func load[T any](c *dirStorage, locker *sync.RWMutex, mgrMaps MapPerManager[T], id ManagerID, name string, kind index.IndexKind, getPointer func(entry *indexEntry[T]) uint64, validateHash func(entry *indexEntry[T], expectedHash []byte, data []byte) error) ([]byte, error) {
	locker.RLock()
	defer locker.RUnlock()
	entry, exists := mgrMaps.Get(id, name)
	if !exists {
		return nil, fmt.Errorf("%w: certificate with name %s does not exist", ErrNotExist, name)
	}
	ptr := getPointer(entry)
	data, err := c.loadContent(ptr, id, kind)
	if err != nil {
		return nil, err
	}
	derivedKey := DeriveKey(ptr, certHashContext, c.storageMasterKey)
	expectedHash := KeyHash(derivedKey, data)
	if err := validateHash(entry, expectedHash[:], data); err != nil {
		return nil, err
	}
	return data, nil
}

func (c *dirStorage) SaveCertificate(id ManagerID, name string, serial SerialNumber, valid ValidityInfo, data []byte) error {
	return save(c, &c.certMapLock, c.certs, index.IndexKind_Cert, id, name, valid, data, func(now time.Time, fileNumber uint64, hashKey []byte) (*index.CertIndex, error) {
		c.highestSerials.note(id, serial)
		return CertInformation(name, data, serial, now, valid, fileNumber, hashKey)
	})
}

func (c *dirStorage) UpdateCertificate(id ManagerID, name string, serial SerialNumber, validity ValidityInfo, data []byte) error {
	return update(c, &c.certMapLock, c.certs, index.IndexKind_Cert, id, name, validity, data, func(entry *indexEntry[index.CertIndex]) uint64 {
		return entry.Value.Pointer.Pointer
	}, func(now time.Time, fileNumber uint64, hashKey []byte) (*index.CertIndex, error) {
		c.highestSerials.note(id, serial)
		return CertInformation(name, data, serial, now, validity, fileNumber, hashKey)
	})
}

func (c *dirStorage) DeleteCertificate(id ManagerID, name string) error {
	return deleteLock(c, &c.certMapLock, c.certs, index.IndexKind_Cert, id, name, func(entry *indexEntry[index.CertIndex]) uint64 {
		entry.Value.Common.SetRevoked(true)
		return entry.Value.Pointer.Pointer
	})
}

func (c *dirStorage) LoadCertificate(id ManagerID, name string) ([]byte, error) {
	return load(c, &c.certMapLock, c.certs, id, name, index.IndexKind_Cert, func(entry *indexEntry[index.CertIndex]) uint64 {
		return entry.Value.Pointer.Pointer
	}, func(entry *indexEntry[index.CertIndex], expectedHash []byte, _ []byte) error {
		if subtle.ConstantTimeCompare(expectedHash[:], entry.Value.CertificateHash.Hash[:]) != 1 {
			return fmt.Errorf("certificate hash does not match")
		}
		return nil
	})
}

func (c *dirStorage) MatchCertificate(id ManagerID, name string, certData []byte) (bool, error) {
	c.certMapLock.RLock()
	defer c.certMapLock.RUnlock()
	entry, exists := c.certs.Get(id, name)
	if !exists {
		return false, fmt.Errorf("%w: certificate with name %s does not exist", ErrNotExist, name)
	}
	hash := KeyHash(DeriveKey(entry.Value.Pointer.Pointer, certHashContext, c.storageMasterKey), certData)
	return subtle.ConstantTimeCompare(hash[:], entry.Value.CertificateHash.Hash[:]) == 1, nil
}

func (c *dirStorage) SaveKeyPair(id ManagerID, name string, serial SerialNumber, valid ValidityInfo, privData, certData []byte) error {
	return save(c, &c.certMapLock, c.keypairs, index.IndexKind_Keypair, id, name, valid, append(privData, certData...), func(now time.Time, fileNumber uint64, hashKey []byte) (*index.KeyPairIndex, error) {
		c.highestSerials.note(id, serial)
		return KeyPairInformation(name, now, valid, serial, privData, certData, fileNumber, fileNumber, hashKey)
	})
}

func (c *dirStorage) UpdateKeyPair(id ManagerID, name string, serial SerialNumber, validity ValidityInfo, privData, certData []byte) error {
	return update(c, &c.certMapLock, c.keypairs, index.IndexKind_Keypair, id, name, validity, append(privData, certData...), func(entry *indexEntry[index.KeyPairIndex]) uint64 {
		return entry.Value.Cert.Pointer.Pointer
	}, func(now time.Time, fileNumber uint64, hashKey []byte) (*index.KeyPairIndex, error) {
		c.highestSerials.note(id, serial)
		return KeyPairInformation(name, now, validity, serial, privData, certData, fileNumber, fileNumber, hashKey)
	})
}

func (c *dirStorage) DeleteKeyPair(id ManagerID, name string) error {
	/*
		c.certMapLock.Lock()
		defer c.certMapLock.Unlock()
		entry, exists := c.keypairs.Get(id, name)
		if !exists {
			return fmt.Errorf("%w: key pair with name %s does not exist", ErrNotExist, name)
		}
		return c.deleteKeyPair(id, name, entry)
	*/
	return deleteLock(c, &c.certMapLock, c.keypairs, index.IndexKind_Keypair, id, name, func(entry *indexEntry[index.KeyPairIndex]) uint64 {
		entry.Value.Cert.Common.SetRevoked(true)
		return entry.Value.Cert.Pointer.Pointer
	})
}

func (c *dirStorage) LoadKeyPair(id ManagerID, name string) ([]byte, []byte, error) {
	/*
		c.certMapLock.RLock()
		defer c.certMapLock.RUnlock()
		entry, exists := c.keypairs.Get(id, name)
		if !exists {
			return nil, nil, fmt.Errorf("%w: key pair with name %s does not exist", ErrNotExist, name)
		}
		ptr := entry.Value.Cert.Pointer.Pointer
		data, err := c.loadContent(ptr, id)
		if err != nil {
			return nil, nil, err
		}
		derivedKey := DeriveKey(ptr, certHashContext, c.storageMasterKey)
		expectedHash := KeyHash(derivedKey, data)
		if subtle.ConstantTimeCompare(expectedHash[:], entry.Value.Cert.CertificateHash.Hash[:]) != 1 {
			return nil, nil, fmt.Errorf("key pair hash does not match")
		}
		privLen := entry.Value.PrivLen
		pubLen := entry.Value.Cert.CertLen
		if uint64(privLen+pubLen) != uint64(len(data)) {
			return nil, nil, fmt.Errorf("key pair data length mismatch")
		}
		if int(privLen) > len(data) {
			return nil, nil, fmt.Errorf("invalid private key length")
		}
		return data[:privLen], data[privLen:], nil
	*/
	peivLen := 0
	data, err := load(c, &c.certMapLock, c.keypairs, id, name, index.IndexKind_Keypair, func(entry *indexEntry[index.KeyPairIndex]) uint64 {
		return entry.Value.Cert.Pointer.Pointer
	}, func(entry *indexEntry[index.KeyPairIndex], expectedHash []byte, data []byte) error {
		if subtle.ConstantTimeCompare(expectedHash[:], entry.Value.Cert.CertificateHash.Hash[:]) != 1 {
			return fmt.Errorf("key pair hash does not match")
		}
		if uint64(entry.Value.PrivLen+entry.Value.Cert.CertLen) != uint64(len(data)) {
			return fmt.Errorf("key pair data length mismatch")
		}
		if int(entry.Value.PrivLen) > len(data) {
			return fmt.Errorf("invalid private key length")
		}
		peivLen = int(entry.Value.PrivLen)
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return data[:peivLen], data[peivLen:], nil
}

func (c *dirStorage) SavePrivateKey(id ManagerID, name string, validity ValidityInfo, data []byte) error {
	return save(c, &c.certMapLock, c.privKeys, index.IndexKind_Priv, id, name, validity, data, func(now time.Time, fileNumber uint64, hashKey []byte) (*index.PrivateKeyIndex, error) {
		return PrivateKeyInformation(name, data, fileNumber, now, validity, hashKey)
	})
}

func (c *dirStorage) UpdatePrivateKey(id ManagerID, name string, validity ValidityInfo, data []byte) error {
	return update(c, &c.certMapLock, c.privKeys, index.IndexKind_Priv, id, name, validity, data, func(entry *indexEntry[index.PrivateKeyIndex]) uint64 {
		return entry.Value.Pointer.Pointer
	}, func(now time.Time, fileNumber uint64, hashKey []byte) (*index.PrivateKeyIndex, error) {
		return PrivateKeyInformation(name, data, fileNumber, now, validity, hashKey)
	})
}

func (c *dirStorage) LoadPrivateKey(id ManagerID, name string) ([]byte, error) {
	return load(c, &c.certMapLock, c.privKeys, id, name, index.IndexKind_Priv, func(entry *indexEntry[index.PrivateKeyIndex]) uint64 {
		return entry.Value.Pointer.Pointer
	}, func(entry *indexEntry[index.PrivateKeyIndex], expectedHash []byte, data []byte) error {
		if subtle.ConstantTimeCompare(expectedHash[:], entry.Value.PrivateKeyHash.Hash[:]) != 1 {
			return fmt.Errorf("private key hash does not match")
		}
		return nil
	})
}

func (c *dirStorage) DeletePrivateKey(id ManagerID, name string) error {
	return deleteLock(c, &c.certMapLock, c.privKeys, index.IndexKind_Priv, id, name, func(entry *indexEntry[index.PrivateKeyIndex]) uint64 {
		entry.Value.Common.SetRevoked(true)
		return entry.Value.Pointer.Pointer
	})
}

func (c *dirStorage) SaveBlob(id ManagerID, name string, valid ValidityInfo, data []byte) error {
	return save(c, &c.certMapLock, c.blobs, index.IndexKind_Blob, id, name, valid, data, func(now time.Time, fileNumber uint64, hashKey []byte) (*index.BlobIndex, error) {
		return BlobInformation(name, data, fileNumber, now, valid, hashKey)
	})
}

func (c *dirStorage) UpdateBlob(id ManagerID, name string, validity ValidityInfo, data []byte) error {
	return update(c, &c.certMapLock, c.blobs, index.IndexKind_Blob, id, name, validity, data, func(entry *indexEntry[index.BlobIndex]) uint64 {
		return entry.Value.Pointer.Pointer
	}, func(now time.Time, fileNumber uint64, hashKey []byte) (*index.BlobIndex, error) {
		return BlobInformation(name, data, fileNumber, now, validity, hashKey)
	})
}

func (c *dirStorage) LoadBlob(id ManagerID, name string) ([]byte, error) {
	return load(c, &c.certMapLock, c.blobs, id, name, index.IndexKind_Blob, func(entry *indexEntry[index.BlobIndex]) uint64 {
		return entry.Value.Pointer.Pointer
	}, func(entry *indexEntry[index.BlobIndex], expectedHash []byte, data []byte) error {
		if subtle.ConstantTimeCompare(expectedHash[:], entry.Value.BlobHash.Hash[:]) != 1 {
			return fmt.Errorf("blob hash does not match")
		}
		return nil
	})
}

func (c *dirStorage) DeleteBlob(id ManagerID, name string) error {
	return deleteLock(c, &c.certMapLock, c.blobs, index.IndexKind_Blob, id, name, func(entry *indexEntry[index.BlobIndex]) uint64 {
		entry.Value.Common.SetRevoked(true)
		return entry.Value.Pointer.Pointer
	})
}

func (c *dirStorage) GetBlobRawIndex(id ManagerID, name string) (*index.BlobIndex, error) {
	c.certMapLock.RLock()
	defer c.certMapLock.RUnlock()
	entry, exists := c.blobs.Get(id, name)
	if !exists {
		return nil, fmt.Errorf("%w: blob with name %s does not exist", ErrNotExist, name)
	}
	copy := entry.Value
	return &copy, nil
}

func (c *dirStorage) GetPrivateKeyRawIndex(id ManagerID, name string) (*index.PrivateKeyIndex, error) {
	c.certMapLock.RLock()
	defer c.certMapLock.RUnlock()
	entry, exists := c.privKeys.Get(id, name)
	if !exists {
		return nil, fmt.Errorf("%w: private key with name %s does not exist", ErrNotExist, name)
	}
	copy := entry.Value
	return &copy, nil
}

func (c *dirStorage) GetCertificateRawIndex(id ManagerID, name string) (*index.CertIndex, error) {
	c.certMapLock.RLock()
	defer c.certMapLock.RUnlock()
	entry, exists := c.certs.Get(id, name)
	if !exists {
		return nil, fmt.Errorf("%w: certificate with name %s does not exist", ErrNotExist, name)
	}
	copy := entry.Value
	return &copy, nil
}

func (c *dirStorage) GetKeyPairRawIndex(id ManagerID, name string) (*index.KeyPairIndex, error) {
	c.certMapLock.RLock()
	defer c.certMapLock.RUnlock()
	entry, exists := c.keypairs.Get(id, name)
	if !exists {
		return nil, fmt.Errorf("%w: key pair with name %s does not exist", ErrNotExist, name)
	}
	copy := entry.Value
	return &copy, nil
}

func (c *dirStorage) GetCertificateCount(mgrID ManagerID) int {
	c.certMapLock.RLock()
	defer c.certMapLock.RUnlock()
	return int(c.certs.GetCount(mgrID))
}

func (c *dirStorage) GetKeyPairCount(mgrID ManagerID) int {
	c.certMapLock.RLock()
	defer c.certMapLock.RUnlock()
	return int(c.keypairs.GetCount(mgrID))
}

func (c *dirStorage) GetPrivateKeyCount(mgrID ManagerID) int {
	c.certMapLock.RLock()
	defer c.certMapLock.RUnlock()
	return int(c.privKeys.GetCount(mgrID))
}

func (c *dirStorage) GetBlobCount(mgrID ManagerID) int {
	c.certMapLock.RLock()
	defer c.certMapLock.RUnlock()
	return int(c.blobs.GetCount(mgrID))
}

func (c *dirStorage) ListCertificates(mgrID ManagerID) []index.CertIndex {
	c.certMapLock.RLock()
	defer c.certMapLock.RUnlock()
	return c.certs.List(mgrID)
}

func (c *dirStorage) ListKeyPairs(mgrID ManagerID) []index.KeyPairIndex {
	c.certMapLock.RLock()
	defer c.certMapLock.RUnlock()
	return c.keypairs.List(mgrID)
}

func (c *dirStorage) ListPrivateKeys(mgrID ManagerID) []index.PrivateKeyIndex {
	c.certMapLock.RLock()
	defer c.certMapLock.RUnlock()
	return c.privKeys.List(mgrID)
}

func (c *dirStorage) ListBlobs(mgrID ManagerID) []index.BlobIndex {
	c.certMapLock.RLock()
	defer c.certMapLock.RUnlock()
	return c.blobs.List(mgrID)
}

func (c *dirStorage) DeleteExpired(at time.Time) error {
	c.certMapLock.Lock()
	defer c.certMapLock.Unlock()
	var errs []error
	errs = append(errs, c.repairIndex(), c.revokeStaleCerts())
	expired := expiredRecords(c.certs, index.IndexKind_Cert, at.Add(-c.certRetention), func(v *index.CertIndex) (uint64, *index.IndexCommonInfo) {
		return v.Pointer.Pointer, &v.Common
	})
	expired = append(expired, expiredRecords(c.keypairs, index.IndexKind_Keypair, at, func(v *index.KeyPairIndex) (uint64, *index.IndexCommonInfo) {
		return v.Cert.Pointer.Pointer, &v.Cert.Common
	})...)
	expired = append(expired, expiredRecords(c.privKeys, index.IndexKind_Priv, at, func(v *index.PrivateKeyIndex) (uint64, *index.IndexCommonInfo) {
		return v.Pointer.Pointer, &v.Common
	})...)
	errs = append(errs, c.revokeExpired(expired))
	for mgrID, blobs := range c.blobs {
		for name, entry := range blobs {
			validity := &ValidityInfo{
				NotBefore: time.Unix(int64(entry.Value.Common.NotBefore.Seconds), 0),
				NotAfter:  time.Unix(int64(entry.Value.Common.NotAfter.Seconds), 0),
			}
			if validity.Expired(at) {
				// blobs do not have a dedicated delete function
				c.blobs.Delete(mgrID, name)
			}
		}
	}
	return errors.Join(errs...)
}

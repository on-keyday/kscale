package cplanefile

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/on-keyday/kscale/desiredstate"
)

// Store layout (under dir):
//
//	blobs/sha256/<hex>   content, named by its sha256; written once, never modified
//	index.json           name -> current descriptor + previous versions
//
// A write puts the content into blobs/ first (temp file, fsync, rename, fsync of the
// directory), then replaces index.json the same way. The rename of index.json is the
// commit point: before it, readers (and a restarted CP) see the previous index, whose
// blobs are untouched; once it has happened the write counts as done, even if the
// fsync of the directory after it fails. A blob no index entry references (an upload
// that failed after its blob landed, a version pushed out of the history) is removed
// under the lock and again on open, as are temp files a crash left behind.

const (
	indexFile    = "index.json"
	blobsDir     = "blobs/sha256"
	tempPrefix   = ".tmp-"
	indexVersion = 1
	// DigestPrefix starts every digest the store reports (the OCI descriptor form).
	DigestPrefix = "sha256:"

	DefaultHistoryDepth  = 3
	DefaultMaxFileBytes  = 64 << 20
	DefaultMaxTotalBytes = 1 << 30
)

// Descriptor names one version of a file's content and records how it became current.
type Descriptor struct {
	Digest     string    `json:"digest"` // "sha256:<64 hex>"
	Size       int64     `json:"size"`
	UploadedAt time.Time `json:"uploaded_at"`
	// UploadedBy is the CommonName of the caller that made this content current
	// (upload or restore); empty when unknown (imported from the old flat store).
	UploadedBy string `json:"uploaded_by,omitempty"`
}

// Entry is a stored name: its current content and the versions it replaced, newest
// first, each digest at most once and never the current one.
type Entry struct {
	Current Descriptor   `json:"current"`
	History []Descriptor `json:"history,omitempty"`
}

type index struct {
	Version int               `json:"version"`
	Files   map[string]*Entry `json:"files"`
}

// Options bounds the store. Zero (or negative) values take the defaults.
type Options struct {
	HistoryDepth int   // previous versions kept per name
	MaxFileBytes int64 // largest content one upload may carry
	// MaxTotalBytes bounds the distinct blobs the index references, history included.
	// An upload over it first drops the oldest previous versions of its own name, and
	// is refused only when the current contents alone would not fit.
	MaxTotalBytes int64
	// LegacyDir is the flat directory of the store before this layout (one file per
	// name). On open, each of its files whose name the index lacks is imported, and
	// the directory is then renamed to LegacyDir + ".imported" (kept for a manual
	// rollback). Empty: nothing to import.
	LegacyDir string
	Logger    *slog.Logger
}

// PutCondition is an upload's precondition on the name's current content.
type PutCondition struct {
	ExpectDigest string // the current content must have this digest (If-Match)
	ExpectAbsent bool   // the name must not exist (If-None-Match: *)
}

// PutResult describes what a Put did.
type PutResult struct {
	Current  Descriptor
	Changed  bool   // false: the name already held this content; the index was not written
	Replaced string // digest of the content this Put replaced ("" when the name was new or unchanged)
}

type Store struct {
	dir    string
	opts   Options
	logger *slog.Logger

	mu       sync.RWMutex
	idx      *index
	verified sync.Map // digest -> struct{}: blobs read back intact since open

	cbMu     sync.Mutex
	onUpload []func(name string)

	// Seams for failure tests; the os functions in production.
	rename    func(oldpath, newpath string) error
	writeFile func(f *os.File, data []byte) (int, error)
	syncDir   func(dir string) error
	now       func() time.Time
}

// NewStore opens (creating if needed) the store in dir, drops what an interrupted
// write left behind, and imports opts.LegacyDir.
func NewStore(dir string, opts Options) (*Store, error) {
	if opts.HistoryDepth <= 0 {
		opts.HistoryDepth = DefaultHistoryDepth
	}
	if opts.MaxFileBytes <= 0 {
		opts.MaxFileBytes = DefaultMaxFileBytes
	}
	if opts.MaxTotalBytes <= 0 {
		opts.MaxTotalBytes = DefaultMaxTotalBytes
	}
	s := &Store{
		dir: dir, opts: opts, logger: opts.Logger,
		rename:    os.Rename,
		writeFile: func(f *os.File, data []byte) (int, error) { return f.Write(data) },
		syncDir:   syncDir,
		now:       time.Now,
	}
	if s.logger == nil {
		s.logger = slog.New(slog.DiscardHandler)
	}
	if err := os.MkdirAll(filepath.Join(dir, blobsDir), 0o755); err != nil {
		return nil, err
	}
	for _, d := range []string{filepath.Dir(dir), dir, filepath.Join(dir, "blobs")} {
		if err := syncDir(d); err != nil {
			return nil, err
		}
	}
	idx, err := s.loadIndex()
	if err != nil {
		return nil, err
	}
	s.idx = idx
	s.mu.Lock()
	defer s.mu.Unlock()
	s.removeTemps()
	if opts.LegacyDir != "" {
		if err := s.importLegacy(opts.LegacyDir); err != nil {
			return nil, fmt.Errorf("cplane_file: import %s: %w", opts.LegacyDir, err)
		}
	}
	s.gc()
	return s, nil
}

// OnUpload registers a callback fired (with the name) after each successful upload
// or restore — also one that found the content already there, so re-uploading a file
// re-ships it as it always did. The node_file and dp_object reconciles subscribe.
func (s *Store) OnUpload(fn func(name string)) {
	s.cbMu.Lock()
	defer s.cbMu.Unlock()
	s.onUpload = append(s.onUpload, fn)
}

func (s *Store) notifyUpload(name string) {
	s.cbMu.Lock()
	fns := append([]func(string){}, s.onUpload...)
	s.cbMu.Unlock()
	for _, fn := range fns {
		fn(name)
	}
}

// CleanName reduces a caller's file name to the stored name (its last path element,
// as before) and refuses names with no file in them.
func CleanName(name string) (string, error) {
	base := filepath.Base(name)
	if base == "." || base == ".." || base == string(filepath.Separator) {
		return "", fmt.Errorf("cplane_file: invalid file name %q", name)
	}
	return base, nil
}

// Digest returns content's digest in the form the store reports.
func Digest(content []byte) string {
	sum := sha256.Sum256(content)
	return DigestPrefix + hex.EncodeToString(sum[:])
}

// validDigest reports whether d is a full digest as the store reports it.
func validDigest(d string) bool {
	h, ok := strings.CutPrefix(d, DigestPrefix)
	if !ok || len(h) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(h)
	return err == nil && strings.ToLower(h) == h
}

func (s *Store) blobPath(digest string) string {
	return filepath.Join(s.dir, blobsDir, strings.TrimPrefix(digest, DigestPrefix))
}

// Read returns name's current content (name reduced to its last path element, as
// upload stores it), checked against its descriptor, so a damaged blob is an error
// rather than a push.
func (s *Store) Read(name string) ([]byte, error) {
	name = filepath.Base(name)
	s.mu.RLock()
	defer s.mu.RUnlock()
	e, ok := s.idx.Files[name]
	if !ok {
		return nil, fmt.Errorf("cplane_file %q: %w", name, fs.ErrNotExist)
	}
	return s.readBlob(e.Current)
}

// readBlob reads d's blob and checks its size, and its digest on the first read since
// open (blobs are never modified in place; damage after that is caught on the next
// open, or by an upload of the same content, which re-checks).
func (s *Store) readBlob(d Descriptor) ([]byte, error) {
	b, err := os.ReadFile(s.blobPath(d.Digest))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) != d.Size {
		return nil, fmt.Errorf("cplane_file: blob %s is %d bytes, want %d", d.Digest, len(b), d.Size)
	}
	if _, ok := s.verified.Load(d.Digest); !ok {
		if Digest(b) != d.Digest {
			return nil, fmt.Errorf("cplane_file: blob %s does not match its digest", d.Digest)
		}
		s.verified.Store(d.Digest, struct{}{})
	}
	return b, nil
}

// blobIntact reports whether d's blob is on disk with exactly d's content.
func (s *Store) blobIntact(d Descriptor) bool {
	b, err := os.ReadFile(s.blobPath(d.Digest))
	return err == nil && int64(len(b)) == d.Size && Digest(b) == d.Digest
}

// Stat returns a copy of name's entry.
func (s *Store) Stat(name string) (Entry, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	e, ok := s.idx.Files[name]
	if !ok {
		return Entry{}, false
	}
	return Entry{Current: e.Current, History: append([]Descriptor(nil), e.History...)}, true
}

// Names returns the stored names, sorted.
func (s *Store) Names() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	names := make([]string, 0, len(s.idx.Files))
	for n := range s.idx.Files {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// ConflictError is a write whose PutCondition did not hold. It matches
// desiredstate.ErrConflict and its message starts with desiredstate.ConflictPrefix,
// the convention of the declarative stores' expect_revision / expect_absent.
type ConflictError struct {
	Name         string
	Current      string // current digest; "" when the name does not exist
	ExpectDigest string
	ExpectAbsent bool
}

func (e *ConflictError) Error() string {
	cur := "does not exist"
	if e.Current != "" {
		cur = "holds " + e.Current
	}
	want := "expected it absent"
	if !e.ExpectAbsent {
		want = "expected " + e.ExpectDigest
	}
	return fmt.Sprintf("%scplane_file %q %s, %s: re-read and retry", desiredstate.ConflictPrefix, e.Name, cur, want)
}

func (e *ConflictError) Is(target error) bool { return target == desiredstate.ErrConflict }

// Put makes content the current content of name. by is recorded as the uploader.
// guard, when not nil, is asked before the content of an existing name changes and
// refuses the write by returning an error. The previous content becomes the newest
// history entry. Nothing is changed when any step before the commit fails.
func (s *Store) Put(name string, content []byte, by string, cond PutCondition, guard func(name string) error) (PutResult, error) {
	res, err := s.put(name, content, by, cond, guard)
	if err == nil {
		s.notifyUpload(name)
	}
	return res, err
}

func (s *Store) put(name string, content []byte, by string, cond PutCondition, guard func(string) error) (PutResult, error) {
	if cond.ExpectAbsent && cond.ExpectDigest != "" {
		return PutResult{}, fmt.Errorf("cplane_file %q: expect_absent and expect_digest are exclusive", name)
	}
	if cond.ExpectDigest != "" && !validDigest(cond.ExpectDigest) {
		return PutResult{}, fmt.Errorf("cplane_file %q: expect_digest %q is not a full digest (%s<64 lowercase hex>)", name, cond.ExpectDigest, DigestPrefix)
	}
	if int64(len(content)) > s.opts.MaxFileBytes {
		return PutResult{}, fmt.Errorf("cplane_file %q: %d bytes exceeds the limit of %d", name, len(content), s.opts.MaxFileBytes)
	}
	digest := Digest(content)
	s.mu.Lock()
	defer s.mu.Unlock()
	old, exists := s.idx.Files[name]
	var cur string
	if exists {
		cur = old.Current.Digest
	}
	if (cond.ExpectAbsent && exists) || (cond.ExpectDigest != "" && cond.ExpectDigest != cur) {
		return PutResult{}, &ConflictError{Name: name, Current: cur, ExpectDigest: cond.ExpectDigest, ExpectAbsent: cond.ExpectAbsent}
	}
	if exists && cur == digest {
		// Unchanged. A damaged blob is rewritten from the uploaded bytes, so an
		// upload of the right content repairs it.
		if !s.blobIntact(old.Current) {
			if renamed, err := s.writeAtomic(s.blobPath(digest), content); !renamed {
				return PutResult{}, err
			}
		}
		return PutResult{Current: old.Current}, nil
	}
	if exists && guard != nil {
		if err := guard(name); err != nil {
			return PutResult{}, err
		}
	}
	desc := Descriptor{Digest: digest, Size: int64(len(content)), UploadedAt: s.now().UTC(), UploadedBy: by}
	next := s.idx.clone()
	e := &Entry{Current: desc}
	if exists {
		e.History = pushHistory(old, digest, s.opts.HistoryDepth)
	}
	next.Files[name] = e
	// Over the total: drop this name's oldest versions first.
	for next.totalBytes() > s.opts.MaxTotalBytes && len(e.History) > 0 {
		e.History = e.History[:len(e.History)-1]
	}
	if total := next.totalBytes(); total > s.opts.MaxTotalBytes {
		return PutResult{}, fmt.Errorf("cplane_file %q: the store would hold %d bytes, over the limit of %d (delete unused files)", name, total, s.opts.MaxTotalBytes)
	}
	if err := s.commit(next, desc, content); err != nil {
		return PutResult{}, err
	}
	return PutResult{Current: desc, Changed: true, Replaced: cur}, nil
}

// pushHistory returns the history after current replaces old.Current: old.Current in
// front, then old's history, each digest at most once and never current's (so after
// A -> B -> A the history is [B], not [B, A]), cut to depth.
func pushHistory(old *Entry, current string, depth int) []Descriptor {
	var h []Descriptor
	seen := map[string]bool{current: true}
	for _, d := range append([]Descriptor{old.Current}, old.History...) {
		if !seen[d.Digest] {
			seen[d.Digest] = true
			h = append(h, d)
		}
	}
	if len(h) > depth {
		h = h[:depth]
	}
	return h
}

// Restore makes a version from name's history current again, as an upload of that
// content by `by` would (the same condition and guard apply).
func (s *Store) Restore(name, digest, by string, cond PutCondition, guard func(name string) error) (PutResult, error) {
	content, err := s.historyContent(name, digest)
	if err != nil {
		return PutResult{}, err
	}
	return s.Put(name, content, by, cond, guard)
}

func (s *Store) historyContent(name, digest string) ([]byte, error) {
	if !validDigest(digest) {
		return nil, fmt.Errorf("cplane_file %q: %q is not a full digest (%s<64 lowercase hex>)", name, digest, DigestPrefix)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	e, ok := s.idx.Files[name]
	if !ok {
		return nil, fmt.Errorf("cplane_file %q: %w", name, fs.ErrNotExist)
	}
	for _, d := range e.History {
		if d.Digest == digest {
			return s.readBlob(d)
		}
	}
	return nil, fmt.Errorf("cplane_file %q: %s is not in its history", name, digest)
}

// Delete removes name and its history, after inUse (when not nil) found nothing that
// references it; the check runs under the store's lock. Missing is not an error.
func (s *Store) Delete(name string, inUse func(name string) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if inUse != nil {
		if err := inUse(name); err != nil {
			return err
		}
	}
	if _, ok := s.idx.Files[name]; !ok {
		return nil
	}
	next := s.idx.clone()
	delete(next.Files, name)
	return s.commit(next, Descriptor{}, nil)
}

// commit writes content as blob d (when given and not already stored intact), then
// the index next, and makes next current. A failure before the index rename leaves
// the in-memory index unchanged and removes a blob written here again. Caller holds
// s.mu.
func (s *Store) commit(next *index, d Descriptor, content []byte) error {
	wroteBlob := false
	if d.Digest != "" && !s.blobIntact(d) {
		// A blob already renamed into place is complete (fsynced before the rename)
		// even if the directory sync after it failed; the index sync below covers it.
		if renamed, err := s.writeAtomic(s.blobPath(d.Digest), content); !renamed {
			return err
		}
		wroteBlob = true
	}
	data, err := json.MarshalIndent(next, "", "  ")
	if err != nil {
		return err
	}
	renamed, err := s.writeAtomic(filepath.Join(s.dir, indexFile), data)
	if renamed {
		// Committed: the index on disk is next. Only its durability is in doubt.
		if err != nil {
			s.logger.Warn("cplane_file: index written, but syncing its directory failed", "error", err)
		}
		s.idx = next
		s.gc()
		return nil
	}
	if wroteBlob && !s.idx.references(d.Digest) {
		os.Remove(s.blobPath(d.Digest))
	}
	return err
}

// writeAtomic replaces path with data: a temp file in the same directory, fsync,
// rename over path, fsync of the directory (so the rename itself survives a crash).
// renamed reports whether path now holds data; the temp file never outlives a
// failure.
func (s *Store) writeAtomic(path string, data []byte) (renamed bool, err error) {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, tempPrefix+"*")
	if err != nil {
		return false, err
	}
	defer func() {
		if !renamed {
			os.Remove(tmp.Name())
		}
	}()
	if _, err := s.writeFile(tmp, data); err != nil {
		tmp.Close()
		return false, err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return false, err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return false, err
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}
	if err := s.rename(tmp.Name(), path); err != nil {
		return false, err
	}
	return true, s.syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// loadIndex reads index.json. Without one, the blob directory must be empty: blobs
// with no index mean the index was lost, and opening would let gc remove them all.
func (s *Store) loadIndex() (*index, error) {
	b, err := os.ReadFile(filepath.Join(s.dir, indexFile))
	if errors.Is(err, fs.ErrNotExist) {
		entries, rerr := os.ReadDir(filepath.Join(s.dir, blobsDir))
		if rerr != nil {
			return nil, rerr
		}
		for _, de := range entries {
			if !strings.HasPrefix(de.Name(), tempPrefix) {
				return nil, fmt.Errorf("cplane_file: %s holds blobs but %s is missing; restore it, or move the blobs away to start empty", filepath.Join(s.dir, blobsDir), indexFile)
			}
		}
		return &index{Version: indexVersion, Files: map[string]*Entry{}}, nil
	}
	if err != nil {
		return nil, err
	}
	var idx index
	if err := json.Unmarshal(b, &idx); err != nil {
		return nil, fmt.Errorf("cplane_file: %s: %w", indexFile, err)
	}
	if idx.Version != indexVersion {
		return nil, fmt.Errorf("cplane_file: %s has version %d, this control plane reads %d", indexFile, idx.Version, indexVersion)
	}
	if idx.Files == nil {
		idx.Files = map[string]*Entry{}
	}
	return &idx, nil
}

// importLegacy brings the files of the old flat store into the index: each file whose
// name the index lacks becomes that name's content (uploaded_at = the file's mtime,
// uploader unknown). A name the index already has keeps its content: the index is
// newer than any file left there. When every file has been looked at, the directory
// is renamed out of the way, its files untouched, so a rollback can move it back; an
// interrupted import repeats on the next open. Caller holds s.mu.
func (s *Store) importLegacy(dir string) error {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, de := range entries {
		if de.IsDir() {
			continue
		}
		name := de.Name()
		if _, ok := s.idx.Files[name]; ok {
			s.logger.Warn("cplane_file: not importing a legacy file whose name the store already has", "file", filepath.Join(dir, name))
			continue
		}
		p := filepath.Join(dir, name)
		content, err := os.ReadFile(p) // follows a symlink, as the old store's reads did
		if err != nil {
			s.logger.Warn("cplane_file: legacy file unreadable, not imported", "file", p, "error", err)
			continue
		}
		info, err := os.Stat(p)
		if err != nil {
			return err
		}
		next := s.idx.clone()
		d := Descriptor{Digest: Digest(content), Size: int64(len(content)), UploadedAt: info.ModTime().UTC()}
		next.Files[name] = &Entry{Current: d}
		if err := s.commit(next, d, content); err != nil {
			return err
		}
		s.logger.Info("cplane_file: imported legacy file", "file", name, "digest", d.Digest)
	}
	to := dir + ".imported"
	for i := 1; ; i++ {
		if _, err := os.Lstat(to); errors.Is(err, fs.ErrNotExist) {
			break
		}
		to = fmt.Sprintf("%s.imported.%d", dir, i)
	}
	if err := os.Rename(dir, to); err != nil {
		return err
	}
	return syncDir(filepath.Dir(dir))
}

// removeTemps deletes temp files an interrupted write left. Caller holds s.mu.
func (s *Store) removeTemps() {
	for _, dir := range []string{s.dir, filepath.Join(s.dir, blobsDir)} {
		entries, _ := os.ReadDir(dir)
		for _, de := range entries {
			if strings.HasPrefix(de.Name(), tempPrefix) {
				os.Remove(filepath.Join(dir, de.Name()))
			}
		}
	}
}

// gc removes blobs the index does not reference. Best effort: a blob that stays is
// removed by a later gc. Caller holds s.mu.
func (s *Store) gc() {
	dir := filepath.Join(s.dir, blobsDir)
	entries, _ := os.ReadDir(dir)
	for _, de := range entries {
		if strings.HasPrefix(de.Name(), tempPrefix) || s.idx.references(DigestPrefix+de.Name()) {
			continue
		}
		os.Remove(filepath.Join(dir, de.Name()))
		s.verified.Delete(DigestPrefix + de.Name())
	}
}

func (idx *index) clone() *index {
	n := &index{Version: indexVersion, Files: make(map[string]*Entry, len(idx.Files)+1)}
	for k, v := range idx.Files {
		n.Files[k] = v // entries are replaced, never modified in place
	}
	return n
}

func (idx *index) references(digest string) bool {
	for _, e := range idx.Files {
		if e.Current.Digest == digest {
			return true
		}
		for _, d := range e.History {
			if d.Digest == digest {
				return true
			}
		}
	}
	return false
}

// totalBytes sums the distinct blobs the index references.
func (idx *index) totalBytes() int64 {
	seen := map[string]bool{}
	var total int64
	add := func(d Descriptor) {
		if !seen[d.Digest] {
			seen[d.Digest] = true
			total += d.Size
		}
	}
	for _, e := range idx.Files {
		add(e.Current)
		for _, d := range e.History {
			add(d)
		}
	}
	return total
}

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
	"slices"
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
// and, when Options.FlatDir is set, the flat directory of the store's previous
// format (one file per name, as control planes before this layout read and write
// it), kept holding every name's current content so a control plane rolled back to
// such a binary serves what this one served (see syncFlat for the way back).
//
// A write puts the content into blobs/ (temp file, fsync, rename, fsync of the
// directory), then into the flat directory the same way, then replaces index.json the
// same way. The rename of index.json is the commit point for readers: a failure before
// it undoes the flat file and the blob and leaves the index as it was; once it has
// happened the write counts as done, even if the fsync of the directory after it
// fails. A write cut off by a crash after the flat file changed but before the index
// rename is completed on the next open, which takes the flat directory in (syncFlat);
// only a delete that left that directory empty is reverted there. A blob no index entry
// references is removed under the lock and again on open, as are temp files a crash
// left behind.

const (
	indexFile    = "index.json"
	blobsDir     = "blobs/sha256"
	tempPrefix   = ".tmp-"
	indexVersion = 1
	// flatTempPrefix names this store's temp files in the flat directory, where any
	// other name may be a stored file; CleanName refuses names that start with it.
	flatTempPrefix = ".cplane-store-tmp-"
	// flatMarkDir/flatMarkFile, inside the flat directory, mark it as holding a file
	// for every index name, so a name missing there was deleted there. A non-empty
	// directory: the previous binary lists only files, and can neither upload over
	// nor delete it. Created last when the flat directory is (re)built, removed before
	// missing files are written back and when a file could not be put back.
	flatMarkDir  = ".cplane-store"
	flatMarkFile = "in-sync"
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
	// (upload or restore); empty when unknown (taken from the flat directory).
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
	// is refused only when the current contents alone would not fit. Not counted: the
	// second copy of each current content in FlatDir. Not refused: files taken in from
	// FlatDir, which nodes were already served.
	MaxTotalBytes int64
	// FlatDir is the directory of the store's previous format (one file per name).
	// Every write keeps it holding each name's current content, and open takes in
	// what an older binary changed there (syncFlat). Empty: no flat directory.
	FlatDir string
	Logger  *slog.Logger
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
	open      func(name string) (*os.File, error)
	writeFile func(f *os.File, data []byte) (int, error)
	syncDir   func(dir string) error
	now       func() time.Time
}

// NewStore opens (creating if needed) the store in dir, drops what an interrupted
// write left behind, and brings the index and opts.FlatDir in line (syncFlat).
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
		open:      os.Open,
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
	if _, err := os.Stat(filepath.Join(dir, indexFile)); errors.Is(err, fs.ErrNotExist) {
		// A fresh store gets its (empty) index before anything else, so a crash during
		// the first import leaves stray blobs next to an index (collected on the next
		// open), never blobs without one (which open refuses).
		if _, err := s.writeAtomic(filepath.Join(dir, indexFile), mustMarshal(idx), tempPrefix); err != nil {
			return nil, err
		}
	}
	if opts.FlatDir != "" {
		if err := s.syncFlat(); err != nil {
			return nil, fmt.Errorf("cplane_file: flat directory %s: %w", opts.FlatDir, err)
		}
	}
	s.gc()
	return s, nil
}

// OnUpload registers a callback fired (with the name) after each successful upload
// or restore — also one that found the content already there, so re-uploading a file
// pushes it to the nodes again (node_file: to those that lost it). The node_file and
// dp_object reconciles subscribe.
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
// as before) and refuses names with no file in them, and the names of the store's
// temp files in the flat directory.
func CleanName(name string) (string, error) {
	base := filepath.Base(name)
	if base == "." || base == ".." || base == string(filepath.Separator) || strings.HasPrefix(base, flatTempPrefix) || base == flatMarkDir {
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

func (s *Store) flatPath(name string) string { return filepath.Join(s.opts.FlatDir, name) }

// Read returns name's current content (name reduced to its last path element, as
// upload stores it), checked against its descriptor, so a damaged blob is an error
// rather than a push.
func (s *Store) Read(name string) ([]byte, error) {
	b, _, err := s.ReadCurrent(name)
	return b, err
}

// ReadCurrent is Read that also returns the descriptor of the content it read: with
// Current and Read, an upload in between would pair one version's digest with
// another's content.
func (s *Store) ReadCurrent(name string) ([]byte, Descriptor, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, err := s.currentLocked(name)
	if err != nil {
		return nil, Descriptor{}, err
	}
	b, err := s.readBlob(d)
	if err != nil {
		return nil, Descriptor{}, err
	}
	return b, d, nil
}

// ReadVersion is ReadCurrent for the version of name with digest, current or previous
// ("" = the current one).
func (s *Store) ReadVersion(name, digest string) ([]byte, Descriptor, error) {
	if digest == "" {
		return s.ReadCurrent(name)
	}
	if !validDigest(digest) {
		return nil, Descriptor{}, fmt.Errorf("cplane_file %q: %q is not a full digest (%s<64 lowercase hex>)", name, digest, DigestPrefix)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	e, ok := s.idx.Files[name]
	if !ok {
		return nil, Descriptor{}, fmt.Errorf("cplane_file %q: %w", name, fs.ErrNotExist)
	}
	for _, d := range append([]Descriptor{e.Current}, e.History...) {
		if d.Digest == digest {
			b, err := s.readBlob(d)
			return b, d, err
		}
	}
	return nil, Descriptor{}, fmt.Errorf("cplane_file %q: %s is neither its current content (%s) nor in its history", name, digest, e.Current.Digest)
}

// Current returns the descriptor of name's current content (name reduced as Read
// does) without reading the content.
func (s *Store) Current(name string) (Descriptor, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.currentLocked(name)
}

func (s *Store) currentLocked(name string) (Descriptor, error) {
	name = filepath.Base(name)
	e, ok := s.idx.Files[name]
	if !ok {
		return Descriptor{}, fmt.Errorf("cplane_file %q: %w", name, fs.ErrNotExist)
	}
	return e.Current, nil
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
		// Unchanged. A damaged blob, or a flat file that lost its content, is
		// rewritten from the uploaded bytes, so an upload of the right content
		// repairs them.
		if !s.blobIntact(old.Current) {
			if _, err := s.writeAtomic(s.blobPath(digest), content, tempPrefix); err != nil {
				return PutResult{}, err
			}
		}
		if s.opts.FlatDir != "" {
			remark, err := s.refillFlat(name)
			if err != nil {
				return PutResult{}, err
			}
			if b, err := os.ReadFile(s.flatPath(name)); err != nil || Digest(b) != digest {
				if _, err := s.writeAtomic(s.flatPath(name), content, flatTempPrefix); err != nil {
					return PutResult{}, err
				}
			}
			if remark {
				s.remarkFlat()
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
	// Refused only when this upload grows a store that is over the limit (it can be,
	// after an older binary's files were taken in): a replacement that does not add
	// bytes always goes through.
	if total := next.totalBytes(); total > s.opts.MaxTotalBytes && total > s.idx.totalBytes() {
		return PutResult{}, fmt.Errorf("cplane_file %q: the store would hold %d bytes, over the limit of %d (delete unused files)", name, total, s.opts.MaxTotalBytes)
	}
	if err := s.commit(name, next, desc, content, true); err != nil {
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
	return s.commit(name, next, Descriptor{}, nil, true)
}

// commit makes next current for name: d's content becomes name's (d.Digest empty:
// name is deleted). In order: files missing from the flat directory (when flat;
// refillFlat), the blob (when not already stored intact), the flat
// file (when flat), the index. Each step's directory fsync must succeed before the
// next starts, so the committed index never points at a blob whose directory entry
// is not durable. A failure before the index rename puts the flat file back to the
// previous content, removes a blob written here, and leaves the in-memory index
// unchanged. Caller holds s.mu.
func (s *Store) commit(name string, next *index, d Descriptor, content []byte, flat bool) error {
	prev := s.idx.Files[name]
	flat = flat && s.opts.FlatDir != ""
	remark := false
	if flat {
		var err error
		if remark, err = s.refillFlat(name); err != nil {
			return err
		}
	}
	wroteBlob := false
	undo := func(flatTouched bool) {
		if flatTouched {
			s.restoreFlat(name, prev)
		}
		if wroteBlob && !s.idx.references(d.Digest) {
			os.Remove(s.blobPath(d.Digest))
		}
	}
	if d.Digest != "" && !s.blobIntact(d) {
		renamed, err := s.writeAtomic(s.blobPath(d.Digest), content, tempPrefix)
		wroteBlob = renamed
		if err != nil {
			undo(false)
			return err
		}
	}
	if flat {
		var err error
		if d.Digest != "" {
			_, err = s.writeAtomic(s.flatPath(name), content, flatTempPrefix)
		} else {
			err = s.removeFlat(name)
		}
		if err != nil {
			undo(true)
			return err
		}
	}
	renamed, err := s.writeAtomic(filepath.Join(s.dir, indexFile), mustMarshal(next), tempPrefix)
	if renamed {
		// Committed: the index on disk is next. Only its durability is in doubt.
		if err != nil {
			s.logger.Warn("cplane_file: index written, but syncing its directory failed", "error", err)
		}
		s.idx = next
		if remark {
			s.remarkFlat()
		}
		s.gc()
		return nil
	}
	undo(flat)
	return err
}

// restoreFlat puts name's flat file back to prev's content (prev nil: no file). If
// it cannot, the flat directory no longer matches the index: the mark is removed so
// the next open deletes nothing for a missing file (a failed delete does not take
// effect), and it is logged as an error, since the next open takes a changed file in
// (a failed upload would). Caller holds s.mu.
func (s *Store) restoreFlat(name string, prev *Entry) {
	b, rerr := os.ReadFile(s.flatPath(name))
	switch {
	case prev == nil && errors.Is(rerr, fs.ErrNotExist):
		return // already as before
	case prev != nil && rerr == nil && Digest(b) == prev.Current.Digest:
		return
	}
	var err error
	restored := false
	if prev == nil {
		if err = os.Remove(s.flatPath(name)); err == nil || errors.Is(err, fs.ErrNotExist) {
			restored, err = true, s.syncDir(s.opts.FlatDir)
		}
	} else {
		var b []byte
		if b, err = s.readBlob(prev.Current); err == nil {
			restored, err = s.writeAtomic(s.flatPath(name), b, flatTempPrefix)
		}
	}
	switch {
	case err == nil:
	case restored:
		s.logger.Warn("cplane_file: flat copy put back, but syncing its directory failed", "file", s.flatPath(name), "error", err)
	default:
		if uerr := s.unmarkFlat(); uerr != nil {
			err = errors.Join(err, uerr)
		}
		s.logger.Error("cplane_file: could not put the flat copy back after a failed write; the next start takes the file there as the current content", "file", s.flatPath(name), "error", err)
	}
}

func mustMarshal(idx *index) []byte {
	b, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		panic(err) // plain structs of strings, numbers and times
	}
	return b
}

func (s *Store) flatMarkPath() string {
	return filepath.Join(s.opts.FlatDir, flatMarkDir, flatMarkFile)
}

// markFlat marks the flat directory (flatMarkDir). Every index name must have its file
// there, durably.
func (s *Store) markFlat() error {
	if err := os.MkdirAll(filepath.Dir(s.flatMarkPath()), 0o755); err != nil {
		return err
	}
	if _, err := s.writeAtomic(s.flatMarkPath(), []byte("this directory holds the current content of every cplane_file; do not remove files here, delete them through the control plane\n"), flatTempPrefix); err != nil {
		return err
	}
	return s.syncDir(s.opts.FlatDir)
}

// unmarkFlat removes the mark, durably: a file written after it returned is never on
// disk together with the mark.
func (s *Store) unmarkFlat() error {
	if err := os.RemoveAll(filepath.Dir(s.flatMarkPath())); err != nil {
		return err
	}
	return s.syncDir(s.opts.FlatDir)
}

func (s *Store) flatMarked() bool {
	_, err := os.Stat(s.flatMarkPath())
	return err == nil
}

// flatNames returns the names in entries, the flat directory's, that are files there
// (also ones that cannot be read).
func flatNames(entries []fs.DirEntry) map[string]bool {
	names := map[string]bool{}
	for _, de := range entries {
		if !de.IsDir() && !strings.HasPrefix(de.Name(), flatTempPrefix) {
			names[de.Name()] = true
		}
	}
	return names
}

// missingFrom returns the index names not in present, sorted.
func (idx *index) missingFrom(present map[string]bool) []string {
	var missing []string
	for name := range idx.Files {
		if !present[name] {
			missing = append(missing, name)
		}
	}
	sort.Strings(missing)
	return missing
}

// fillFlat writes the files of names into the flat directory from the index and
// reports whether all were written. The directory must not be marked when they are
// missing there: cut off halfway, a marked one would have the rest deleted on the next open. The blobs are checked
// against their digests, as the next open takes in what is written here.
func (s *Store) fillFlat(names []string) bool {
	complete := true
	for _, name := range names {
		d := s.idx.Files[name].Current
		s.verified.Delete(d.Digest)
		b, err := s.readBlob(d)
		if err == nil {
			_, err = s.writeAtomic(s.flatPath(name), b, flatTempPrefix)
		}
		if err != nil {
			s.logger.Error("cplane_file: could not write a file into the flat directory", "file", name, "error", err)
			complete = false
			continue
		}
		s.logger.Info("cplane_file: wrote a missing file into the flat directory", "file", name)
	}
	return complete
}

// refillFlat, before a write of name, puts back the other files the flat directory
// lost while this store runs. No older binary runs beside this one, so a file missing
// now was not deleted by one; left missing, it would be taken as deleted on the next
// open. The mark is off while files are missing, name's included; remark reports that
// it is to be set (remarkFlat) once name is written. Caller holds s.mu.
func (s *Store) refillFlat(name string) (remark bool, err error) {
	dir := s.opts.FlatDir
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return false, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false, err
	}
	missing := s.idx.missingFrom(flatNames(entries))
	marked := s.flatMarked()
	if marked && len(missing) == 0 {
		return false, nil
	}
	if len(missing) > 0 {
		s.logger.Warn("cplane_file: files are missing from the flat directory; writing them back (a delete goes through the control plane, not through this directory)", "dir", dir, "files", missing)
	}
	if marked {
		if err := s.unmarkFlat(); err != nil {
			return false, err
		}
	} else if err := s.syncDir(filepath.Dir(dir)); err != nil { // dir may be new
		return false, err
	}
	return s.fillFlat(slices.DeleteFunc(missing, func(n string) bool { return n == name })), nil
}

// remarkFlat marks the flat directory after a write. Failing that, the directory stays
// unmarked: the next open deletes nothing, and the next write tries again.
func (s *Store) remarkFlat() {
	if err := s.markFlat(); err != nil {
		s.logger.Warn("cplane_file: could not mark the flat directory", "dir", s.opts.FlatDir, "error", err)
	}
}

func (s *Store) removeFlat(name string) error {
	if err := os.Remove(s.flatPath(name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return s.syncDir(s.opts.FlatDir)
}

// writeAtomic replaces path with data: a temp file (named prefix*) in the same
// directory, fsync, rename over path, fsync of the directory (so the rename itself
// survives a crash). renamed reports whether path now holds data; the temp file
// never outlives a failure.
func (s *Store) writeAtomic(path string, data []byte, prefix string) (renamed bool, err error) {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, prefix+"*")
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
	// The names and digests become file paths, and the index may come out of a backup file
	// anyone could have made (package cpbackup).
	for name, e := range idx.Files {
		if clean, err := CleanName(name); err != nil || clean != name {
			return nil, fmt.Errorf("cplane_file: %s has the invalid file name %q", indexFile, name)
		}
		if e == nil {
			return nil, fmt.Errorf("cplane_file: %s has nothing for %q", indexFile, name)
		}
		for _, d := range append([]Descriptor{e.Current}, e.History...) {
			if !validDigest(d.Digest) {
				return nil, fmt.Errorf("cplane_file: %s has the invalid digest %q for %q", indexFile, d.Digest, name)
			}
		}
	}
	return &idx, nil
}

// syncFlat brings the index in line with the flat directory on open. While this
// store runs, the flat directory holds exactly the index's current contents, so a
// difference found here was made by something else: a control plane rolled back to a
// binary from before this layout, which reads and writes that directory as its whole
// store (or, the first time, the files that store left), or a write of this store
// that a crash cut off after the flat file changed. Either way the flat directory is
// what nodes were served last, so it wins:
//
//   - a file whose name the index lacks: imported;
//   - a file with other content than the index's current: that content becomes
//     current (the index's goes to the history);
//   - an index name with no file: deleted, but only while the flat directory carries
//     this store's mark (flatMarkDir). Without it — the directory was just created
//     (by this store, or empty by an older binary), a rebuild was cut off, or a write
//     could not be undone — a missing file is written from the index instead.
//
// A marked directory with no file left but dot files is what `rm cplane_files/*` leaves.
// An older binary that deleted every file leaves the same, but a wrong guess that way
// brings back files to delete again, and the other way loses every content and its
// history. So it is taken as unmarked.
//
// uploaded_at is the file's mtime and the uploader unknown. An unreadable file is
// logged, and its name keeps what the index has (or stays absent). It is there, not
// missing, so it does not keep the directory from being marked. It is left alone, since
// it may hold content the index lacks, except a dangling link of an index name: that
// holds nothing and is replaced from the index, or removing it by hand would delete the
// name. Caller holds s.mu.
func (s *Store) syncFlat() error {
	dir := s.opts.FlatDir
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := syncDir(filepath.Dir(dir)); err != nil {
		return err
	}
	if err := s.moveFromMarkName(); err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	present := flatNames(entries)
	marked := s.flatMarked()
	if marked && s.idx.clearedIn(present) {
		s.logger.Warn("cplane_file: the flat directory was emptied; keeping the files and writing them back (if they were deleted by an older control plane, or by a delete here that was cut off, delete them again)", "dir", dir)
		if err := s.unmarkFlat(); err != nil {
			return err
		}
		marked = false
	}
	for _, de := range entries {
		name := de.Name()
		if !present[name] {
			continue
		}
		p := s.flatPath(name)
		content, err := os.ReadFile(p) // follows a symlink, as the old store's reads did
		if err != nil {
			_, ok := s.idx.Files[name]
			s.logger.Error("cplane_file: a file in the flat directory is unreadable (upload it again to replace it; removing it there deletes the name)", "file", p, "stored", ok, "error", err)
			if ok && errors.Is(err, fs.ErrNotExist) {
				s.fillFlat([]string{name}) // replaces the link; failing that, it stays
			}
			continue
		}
		info, err := os.Stat(p)
		if err != nil {
			return err
		}
		d := Descriptor{Digest: Digest(content), Size: int64(len(content)), UploadedAt: info.ModTime().UTC()}
		old, ok := s.idx.Files[name]
		if ok && old.Current.Digest == d.Digest {
			continue
		}
		next := s.idx.clone()
		e := &Entry{Current: d}
		if ok {
			e.History = pushHistory(old, d.Digest, s.opts.HistoryDepth)
			s.logger.Warn("cplane_file: the flat directory holds other content than the index; taking it (an older control plane wrote it, or a write here was cut off)", "file", name, "was", old.Current.Digest, "now", d.Digest)
		} else {
			s.logger.Info("cplane_file: imported a file of the flat directory", "file", name, "digest", d.Digest)
		}
		next.Files[name] = e
		if err := s.commit(name, next, d, content, false); err != nil {
			return err
		}
	}
	missing := s.idx.missingFrom(present)
	if !marked {
		if !s.fillFlat(missing) {
			return nil
		}
		return s.markFlat() // every file is in place
	}
	for _, name := range missing {
		s.logger.Warn("cplane_file: deleting a file that is gone from the flat directory (an older control plane deleted it, or a delete here was cut off)", "file", name, "was", s.idx.Files[name].Current.Digest)
		next := s.idx.clone()
		delete(next.Files, name)
		if err := s.commit(name, next, Descriptor{}, nil, false); err != nil {
			return err
		}
	}
	return nil
}

// clearedIn reports whether the flat directory, holding the files present, has none
// left that a shell's `*` matches, while the index has such a name.
func (idx *index) clearedIn(present map[string]bool) bool {
	for name := range present {
		if !strings.HasPrefix(name, ".") {
			return false
		}
	}
	for name := range idx.Files {
		if !strings.HasPrefix(name, ".") {
			return true
		}
	}
	return false
}

// moveFromMarkName renames a file that has the mark directory's name, which an older
// binary can store while there is no mark, to a name this store can hold.
func (s *Store) moveFromMarkName() error {
	from := s.flatPath(flatMarkDir)
	info, err := os.Lstat(from)
	if errors.Is(err, fs.ErrNotExist) || (err == nil && info.IsDir()) {
		return nil
	}
	if err != nil {
		return err
	}
	base := flatMarkDir + ".uploaded"
	to := base
	for n := 2; ; n++ {
		_, err := os.Lstat(s.flatPath(to))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if _, ok := s.idx.Files[to]; err != nil && !ok {
			break
		}
		to = fmt.Sprintf("%s-%d", base, n)
	}
	if err := s.rename(from, s.flatPath(to)); err != nil {
		return err
	}
	s.logger.Warn("cplane_file: renamed a file of the flat directory that has a name reserved for this store", "file", flatMarkDir, "to", to)
	return s.syncDir(s.opts.FlatDir)
}

// removeTemps deletes temp files an interrupted write left. Caller holds s.mu.
func (s *Store) removeTemps() {
	clean := func(dir, prefix string) {
		entries, _ := os.ReadDir(dir)
		for _, de := range entries {
			if strings.HasPrefix(de.Name(), prefix) {
				os.Remove(filepath.Join(dir, de.Name()))
				if dir == s.opts.FlatDir {
					s.logger.Info("cplane_file: removed a temp file an interrupted write left", "file", filepath.Join(dir, de.Name()))
				}
			}
		}
	}
	clean(s.dir, tempPrefix)
	clean(filepath.Join(s.dir, blobsDir), tempPrefix)
	if s.opts.FlatDir != "" {
		clean(s.opts.FlatDir, flatTempPrefix)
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

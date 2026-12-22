package cplanefile

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"syscall"
)

// Snapshot is the store at one point in time: the index and every blob it references
// (previous versions included). The flat directory is not in it: it holds copies of the
// current contents, and NewStore builds a missing one from the index.
type Snapshot struct {
	Index []byte // index.json
	Files int    // names in the index
	Blobs []SnapshotBlob
	// Missing are the digests of referenced blobs that are lost (ErrBlobLost).
	Missing []string
}

// SnapshotBlob is a blob held open: it stays readable when the store removes its file.
type SnapshotBlob struct {
	Digest string // "sha256:<hex>"
	Size   int64
	file   *os.File
}

// ErrBlobLost is a stored version that will not come back by itself: its file is gone,
// holds something else, or is damaged on the disk. Any other failure to read one (too many
// open files, no permission) says nothing about the content.
var ErrBlobLost = errors.New("the stored version is lost")

// lostErrnos are what a gone or damaged file gives. EUCLEAN and EBADMSG are how ext4 and
// XFS report damaged metadata and a wrong checksum.
var lostErrnos = []syscall.Errno{
	syscall.ENOENT, syscall.EIO, syscall.EUCLEAN, syscall.EBADMSG, syscall.EISDIR, syscall.ENOTDIR,
}

func blobError(err error) error {
	for _, e := range lostErrnos {
		if errors.Is(err, e) {
			return fmt.Errorf("%w: %w", ErrBlobLost, err)
		}
	}
	return err
}

// Verify reads the blob and checks it against its size and digest. The error matches
// ErrBlobLost when the content is lost.
func (b *SnapshotBlob) Verify() error {
	h := sha256.New()
	n, err := io.Copy(h, b.Reader())
	if err != nil {
		return blobError(err)
	}
	if n != b.Size || DigestPrefix+hex.EncodeToString(h.Sum(nil)) != b.Digest {
		return fmt.Errorf("%w: its content does not match its digest", ErrBlobLost)
	}
	return nil
}

// Reader reads the blob from its start.
func (b *SnapshotBlob) Reader() io.Reader { return io.NewSectionReader(b.file, 0, b.Size) }

// SnapshotIndexPath and SnapshotBlobPath are the paths, slash-separated and relative to
// the store's directory, the parts of a Snapshot have there.
const SnapshotIndexPath = indexFile

func SnapshotBlobPath(digest string) string {
	return path.Join(blobsDir, digest[len(DigestPrefix):])
}

// Snapshot opens the blobs under the store's lock and calls during, when not nil, before
// releasing it: what during reads belongs to the same point in time. The contents are not
// read here, so the lock is not held for longer when they are large. A lost blob is left
// out and listed in Missing; one that cannot be opened for another reason is an error.
// Close the snapshot after use.
func (s *Store) Snapshot(during func() error) (_ *Snapshot, err error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	snap := &Snapshot{Index: mustMarshal(s.idx), Files: len(s.idx.Files)}
	defer func() {
		if err != nil {
			snap.Close()
		}
	}()
	seen := map[string]bool{}
	for name, e := range s.idx.Files {
		for _, d := range append([]Descriptor{e.Current}, e.History...) {
			if seen[d.Digest] {
				continue
			}
			seen[d.Digest] = true
			f, err := s.open(s.blobPath(d.Digest))
			if err = blobError(err); errors.Is(err, ErrBlobLost) {
				snap.Missing = append(snap.Missing, d.Digest)
				continue
			} else if err != nil {
				return nil, fmt.Errorf("cplane_file %q: %w", name, err)
			}
			snap.Blobs = append(snap.Blobs, SnapshotBlob{Digest: d.Digest, Size: d.Size, file: f})
		}
	}
	if during != nil {
		if err := during(); err != nil {
			return nil, err
		}
	}
	return snap, nil
}

// Close closes the blobs.
func (s *Snapshot) Close() error {
	var errs []error
	for _, b := range s.Blobs {
		errs = append(errs, b.file.Close())
	}
	return errors.Join(errs...)
}

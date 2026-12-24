package dataplane

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	pb "github.com/on-keyday/kscale/protobuf/proto"
	"github.com/on-keyday/kscale/protobuf/wkt"
)

// digestPrefix starts every digest on the wire: "sha256:<64 lowercase hex>", the form
// the control plane's file store reports.
const digestPrefix = "sha256:"

// parseDigest returns the sum a digest names.
func parseDigest(d string) (sum [sha256.Size]byte, err error) {
	h, ok := strings.CutPrefix(d, digestPrefix)
	if !ok || len(h) != hex.EncodedLen(len(sum)) || strings.ToLower(h) != h {
		return sum, fmt.Errorf("dataplane: digest %q: want %s<64 lowercase hex>", d, digestPrefix)
	}
	if _, err := hex.Decode(sum[:], []byte(h)); err != nil {
		return sum, fmt.Errorf("dataplane: digest %q: %w", d, err)
	}
	return sum, nil
}

// sentFileMode is the mode SendFile gives a file.
func sentFileMode(private bool) os.FileMode {
	if private {
		return 0o600
	}
	return 0o644
}

// fileNotices is what an agent's FileReceiver was told of: per file name, the content
// it held then. One per agent process, across its connections.
type fileNotices struct {
	mu   sync.Mutex
	told map[string][sha256.Size]byte
}

func newFileNotices() *fileNotices {
	return &fileNotices{told: map[string][sha256.Size]byte{}}
}

// tell notes that name holds sum and reports whether that is news.
func (n *fileNotices) tell(name string, sum [sha256.Size]byte) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if old, ok := n.told[name]; ok && old == sum {
		return false
	}
	n.told[name] = sum
	return true
}

// HasFile reports whether the file store holds the described content already. If it
// does, HasFile is a SendFile without the content: a FileReceiver this process has not
// told of that content is told now. The file may have come another way (an agent of
// another app that shares the store, a copy by hand, an earlier process).
//
// It hashes the file on disk each time, so a file that was removed, cut short or edited
// on the node is reported absent. So is one that cannot be read: SendFile replaces it.
func (s *dpService) HasFile(ctx context.Context, req *pb.DataplaneServiceHasFileRequest) (*pb.DataplaneServiceHasFileResponse, error) {
	want, err := parseDigest(req.Digest)
	if err != nil {
		return nil, err
	}
	name := filepath.Base(req.SaveAs)
	present, err := fileIs(filepath.Join(s.fileDir, name), want, req.Size, sentFileMode(req.Private))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		s.logger.Warn("dataplane: HasFile: cannot read the file; reporting it absent", "name", name, "error", err)
	}
	if present && s.notices.tell(name, want) {
		s.fileReceived(name)
	}
	return &pb.DataplaneServiceHasFileResponse{Present: present}, nil
}

// fileIs reports whether path is a regular file with this mode and content.
func fileIs(path string, sum [sha256.Size]byte, size int64, mode os.FileMode) (bool, error) {
	fi, err := os.Lstat(path) // SendFile's rename would replace a symlink
	if err != nil {
		return false, err
	}
	if fi.Mode() != mode || fi.Size() != size {
		return false, nil
	}
	got, err := fileSum(path)
	return err == nil && got == sum, err
}

// fileSum hashes a file without holding it in memory.
func fileSum(path string) (sum [sha256.Size]byte, err error) {
	f, err := os.Open(path)
	if err != nil {
		return sum, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return sum, err
	}
	h.Sum(sum[:0])
	return sum, nil
}

// SendFile puts the content into the file store, after checking it against the digest
// if the request has one, and tells a FileReceiver. It does so also for content the
// file already has: whoever wants to spare that asks HasFile first.
func (s *dpService) SendFile(ctx context.Context, req *pb.DataplaneServiceSendFileRequest) (*wkt.Empty, error) {
	name := filepath.Base(req.SaveAs)
	got := sha256.Sum256(req.Content)
	if req.Digest != "" {
		want, err := parseDigest(req.Digest)
		if err != nil {
			return nil, err
		}
		if got != want && req.Private { // the error reaches logs and the node's status
			return nil, fmt.Errorf("dataplane: file %q: the content received (%d bytes) is not what its digest says; the file is left as it was", name, len(req.Content))
		}
		if got != want {
			return nil, fmt.Errorf("dataplane: file %q: the content received (%d bytes) is %s%x, not %s; the file is left as it was", name, len(req.Content), digestPrefix, got, req.Digest)
		}
	}
	if err := writeFileAtomic(filepath.Join(s.fileDir, name), req.Content, sentFileMode(req.Private)); err != nil {
		return nil, err
	}
	// Not an error: the file is in place, and HasFile reports it present from now on.
	if err := syncDir(s.fileDir); err != nil {
		s.logger.Warn("dataplane: SendFile: file written, but syncing its directory failed", "name", name, "error", err)
	}
	s.logger.Info("dataplane: SendFile received", "name", name, "bytes", len(req.Content))
	s.notices.tell(name, got)
	s.fileReceived(name)
	return &wkt.Empty{}, nil
}

func (s *dpService) fileReceived(name string) {
	if r, ok := s.hooks.(FileReceiver); ok {
		r.OnFileReceived(name)
	}
}

// syncDir makes the renames in dir survive a power loss.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// staleTempAge is how old a temp file must be to be taken for a leftover: agents of
// other apps may share the file store and be writing theirs now.
const staleTempAge = time.Hour

// tempName matches the names writeFileAtomic gives its temp files.
var tempName = regexp.MustCompile(`^\..+\.tmp-[0-9]+$`)

// removeStaleTemps removes the temp files that writes cut off by a crash left in dir
// before the given time.
func removeStaleTemps(dir string, before time.Time, logger *slog.Logger) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		logger.Warn("dataplane: look for leftover temp files", "error", err)
		return
	}
	for _, e := range entries {
		if !e.Type().IsRegular() || !tempName.MatchString(e.Name()) {
			continue
		}
		if fi, err := e.Info(); err != nil || !fi.ModTime().Before(before) {
			continue
		}
		if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
			logger.Warn("dataplane: remove a leftover temp file", "name", e.Name(), "error", err)
		}
	}
}

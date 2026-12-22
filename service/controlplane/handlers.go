// Package controlplane backs ControlPlaneService: facts about the control plane
// process itself. version returns the CP's own build, the counterpart of the
// revision each dataplane_node row carries. backup streams an encrypted backup of its
// state (package cpbackup).
package controlplane

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"sync"

	"github.com/on-keyday/kscale/internal/buildinfo"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

type Handlers struct {
	pb.UnimplementedControlPlaneServiceServer
	// Build returns the running binary's build. nil = buildinfo.Read (tests set it).
	Build func() buildinfo.Info
	// WriteBackup writes an encrypted backup and returns how many versions of cplane files
	// it had to leave out because they are lost. nil: no recipient is configured, and
	// Backup is refused. Set before serving.
	WriteBackup func(w io.Writer) (lost int, err error)
	Logger      *slog.Logger

	backupRunning sync.Mutex
}

var _ pb.ControlPlaneServiceServer = (*Handlers)(nil)

func (h *Handlers) Version(ctx context.Context, _ *pbaccess.ResourceControlPlaneActionVersionArgsDTO) (*pbaccess.ResourceControlPlaneActionVersionResponseDTO, error) {
	read := h.Build
	if read == nil {
		read = buildinfo.Read
	}
	b := read()
	return &pbaccess.ResourceControlPlaneActionVersionResponseDTO{
		Revision:     b.Revision,
		RevisionTime: b.Time,
		Modified:     b.Modified,
		GoVersion:    b.GoVersion,
	}, nil
}

// backupChunk is how much of the archive one BackupChunk carries.
const backupChunk = 256 << 10

// Backup streams an encrypted backup. One at a time: each holds the CA's files in memory
// and the cplane files open.
func (h *Handlers) Backup(ctx context.Context, _ *pbaccess.ResourceControlPlaneActionBackupArgsDTO, stream *pb.ControlPlaneServiceBackupServerStream) error {
	return h.backup(ctx, stream.Send)
}

func (h *Handlers) backup(ctx context.Context, send func(*pb.BackupChunk) error) error {
	if h.WriteBackup == nil {
		return errors.New("backup is off: the control plane was started without --backup-recipients")
	}
	if !h.backupRunning.TryLock() {
		return errors.New("another backup is running")
	}
	defer h.backupRunning.Unlock()
	cw := &chunkWriter{ctx: ctx, send: send}
	sum := sha256.New()
	bw := bufio.NewWriterSize(io.MultiWriter(cw, sum), backupChunk)
	lost, err := h.WriteBackup(bw)
	if err == nil {
		err = bw.Flush()
	}
	digest := hex.EncodeToString(sum.Sum(nil))
	if err == nil {
		err = send(&pb.BackupChunk{Sha256: digest, LostVersions: uint32(lost)})
	}
	if h.Logger != nil {
		var caller string
		if p := peer.GetPeer(ctx); p != nil {
			caller = p.CommonName()
		}
		if err != nil {
			h.Logger.Error("control plane backup failed", "common_name", caller, "error", err)
		} else {
			h.Logger.Info("control plane backup sent", "common_name", caller, "bytes", cw.n, "sha256", digest)
		}
	}
	return err
}

type chunkWriter struct {
	ctx  context.Context
	send func(*pb.BackupChunk) error
	n    int64
}

func (w *chunkWriter) Write(p []byte) (int, error) {
	if err := w.ctx.Err(); err != nil {
		return 0, err
	}
	if err := w.send(&pb.BackupChunk{Data: p}); err != nil {
		return 0, err
	}
	w.n += int64(len(p))
	return len(p), nil
}

package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/protobuf/wire"
)

// SavedBackup is what SaveBackup stored.
type SavedBackup struct {
	Size   int64
	SHA256 string // hex
	// LostVersions counts the versions of cplane files that are not in it, because the
	// control plane's disk lost them. The rest is there.
	LostVersions int
}

// SaveBackup asks the control plane for a backup and stores it as path, which must not
// exist. path appears only once the whole backup is on disk. The file is encrypted to the control plane's --backup-recipients, so
// nothing here can look inside: `controlplane restore --check` can.
func SaveBackup(ctx context.Context, src *wire.StreamSource, path string) (SavedBackup, error) {
	if _, err := os.Lstat(path); err == nil {
		return SavedBackup{}, fmt.Errorf("%s exists", path)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return SavedBackup{}, err
	}
	stream, err := pb.NewControlPlaneServiceClient(src).Backup(ctx, &pbaccess.ResourceControlPlaneActionBackupArgsDTO{})
	if err != nil {
		return SavedBackup{}, err
	}
	return saveBackup(path, func() (*pb.BackupChunk, error) { return stream.Recv(ctx) })
}

// ageMagic starts every age file.
var ageMagic = []byte("age-encryption.org/v1\n")

// saveBackup stores what recv returns until io.EOF. The end of the stream alone does not
// show that everything came: the digest in the last chunk does.
func saveBackup(path string, recv func() (*pb.BackupChunk, error)) (b SavedBackup, err error) {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return SavedBackup{}, err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	sum := sha256.New()
	var sent string
	for {
		c, err := recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return SavedBackup{}, err
		}
		if c.Sha256 != "" {
			sent, b.LostVersions = c.Sha256, int(c.LostVersions)
		}
		if b.Size == 0 && len(c.Data) > 0 && !bytes.HasPrefix(c.Data, ageMagic) {
			return SavedBackup{}, errors.New("what the control plane sent is not an encrypted backup")
		}
		if _, err := io.MultiWriter(tmp, sum).Write(c.Data); err != nil {
			return SavedBackup{}, err
		}
		b.Size += int64(len(c.Data))
	}
	if b.Size == 0 {
		return SavedBackup{}, errors.New("the control plane sent an empty backup")
	}
	b.SHA256 = hex.EncodeToString(sum.Sum(nil))
	if sent != b.SHA256 {
		return SavedBackup{}, errors.New("the backup did not arrive whole")
	}
	if err := tmp.Sync(); err != nil {
		return SavedBackup{}, err
	}
	if err := tmp.Close(); err != nil {
		return SavedBackup{}, err
	}
	// Link, not rename: it does not replace a file that appeared meanwhile.
	if err := os.Link(tmp.Name(), path); errors.Is(err, fs.ErrExist) {
		return SavedBackup{}, err
	} else if err != nil {
		// A file system without hard links (FAT, some network mounts).
		if _, serr := os.Lstat(path); !errors.Is(serr, fs.ErrNotExist) {
			return SavedBackup{}, err
		}
		if err := os.Rename(tmp.Name(), path); err != nil {
			return SavedBackup{}, err
		}
	}
	d, err := os.Open(dir)
	if err == nil {
		err = d.Sync()
		d.Close()
	}
	if err != nil {
		return SavedBackup{}, fmt.Errorf("%s is complete, but may not survive a power loss now: %w", path, err)
	}
	return b, nil
}

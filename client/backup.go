package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"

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
	if err := checkNew(path); err != nil {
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
func saveBackup(path string, recv func() (*pb.BackupChunk, error)) (SavedBackup, error) {
	var b SavedBackup
	err := saveNew(path, func(w io.Writer) error {
		sum := sha256.New()
		var sent string
		for {
			c, err := recv()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return err
			}
			if c.Sha256 != "" {
				sent, b.LostVersions = c.Sha256, int(c.LostVersions)
			}
			if b.Size == 0 && len(c.Data) > 0 && !bytes.HasPrefix(c.Data, ageMagic) {
				return errors.New("what the control plane sent is not an encrypted backup")
			}
			if _, err := io.MultiWriter(w, sum).Write(c.Data); err != nil {
				return err
			}
			b.Size += int64(len(c.Data))
		}
		if b.Size == 0 {
			return errors.New("the control plane sent an empty backup")
		}
		b.SHA256 = hex.EncodeToString(sum.Sum(nil))
		if sent != b.SHA256 {
			return errors.New("the backup did not arrive whole")
		}
		return nil
	})
	if err != nil {
		return SavedBackup{}, err
	}
	return b, nil
}

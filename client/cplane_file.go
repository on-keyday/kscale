package client

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"

	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/protobuf/wire"
)

// SavedCplaneFile is what SaveCplaneFile stored.
type SavedCplaneFile struct {
	Size   int
	Digest string // "sha256:<hex>", as cplane-file get reports it
}

// SaveCplaneFile stores the content of the cplane file name as path, which must not exist:
// its current content, or the version with digest ("sha256:<hex>") when that is not empty.
// path appears only once the whole content is on disk and matches the digest.
func SaveCplaneFile(ctx context.Context, src *wire.StreamSource, name, digest, path string) (SavedCplaneFile, error) {
	return saveCplaneFile(ctx, pb.NewCplaneFileServiceClient(src).Download, name, digest, path)
}

type downloadFunc = func(context.Context, *pbaccess.ResourceCplaneFileActionDownloadArgsDTO) (*pbaccess.ResourceCplaneFileActionDownloadResponseDTO, error)

func saveCplaneFile(ctx context.Context, download downloadFunc, name, digest, path string) (SavedCplaneFile, error) {
	if err := checkNew(path); err != nil {
		return SavedCplaneFile{}, err
	}
	resp, err := download(ctx, &pbaccess.ResourceCplaneFileActionDownloadArgsDTO{FileName: name, Sha256: digest})
	if err != nil {
		return SavedCplaneFile{}, err
	}
	sum := sha256.Sum256(resp.Content)
	got := "sha256:" + hex.EncodeToString(sum[:])
	if got != resp.Sha256 {
		return SavedCplaneFile{}, fmt.Errorf("the control plane sent content with digest %s as %s", got, resp.Sha256)
	}
	if digest != "" && got != digest {
		return SavedCplaneFile{}, fmt.Errorf("the control plane sent %s, not %s", got, digest)
	}
	if err := saveNew(path, func(w io.Writer) error {
		_, err := w.Write(resp.Content)
		return err
	}); err != nil {
		return SavedCplaneFile{}, err
	}
	return SavedCplaneFile{Size: len(resp.Content), Digest: got}, nil
}

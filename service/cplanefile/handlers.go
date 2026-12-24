// Package cplanefile holds the hand-written business behind CplaneFileService —
// the control plane's local file store. Files are staged here (upload), listed,
// described (get), read back (download), restored to a previous version, and deleted; DpFile.send,
// node_file and dp_object push a staged file to dataplane nodes. Content is
// stored by its sha256 and every write is committed atomically (store.go). A file
// name is reduced to its last path element.
package cplanefile

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

type Handlers struct {
	pb.UnimplementedCplaneFileServiceServer
	Store *Store
	// InUse, set by the control plane, names the declarations that load a stored
	// file (dp_object entries). Delete refuses while it returns any, and so does an
	// upload or restore that would change the file's content. Optional.
	InUse func(name string) []string
	// Logger tells who downloaded what: the gate records changes only. Optional.
	Logger *slog.Logger
}

var _ pb.CplaneFileServiceServer = (*Handlers)(nil)

// guard refuses a content change of a file a declaration loads: the declaration was
// applied for the content the name held, so new content takes a new name and a
// re-apply of the declaration, never an upload alone.
func (h *Handlers) guard(name string) error {
	if h.InUse == nil {
		return nil
	}
	if refs := h.InUse(name); len(refs) > 0 {
		return fmt.Errorf("cplane file %q is in use by %s: its content cannot change; upload the new content under a new name and re-apply the declaration", name, strings.Join(refs, ", "))
	}
	return nil
}

// caller is the CommonName of the authenticated caller ("" when unknown).
func caller(ctx context.Context) string {
	if p := peer.GetPeer(ctx); p != nil {
		return p.CommonName()
	}
	return ""
}

func (h *Handlers) Upload(ctx context.Context, req *pbaccess.ResourceCplaneFileActionUploadArgsDTO) (*pbaccess.ResourceCplaneFileActionUploadResponseDTO, error) {
	name, err := CleanName(req.FileName)
	if err != nil {
		return nil, err
	}
	res, err := h.Store.Put(name, req.Content, caller(ctx), PutCondition{ExpectDigest: req.ExpectDigest, ExpectAbsent: req.ExpectAbsent}, h.guard)
	if err != nil {
		return nil, err
	}
	return &pbaccess.ResourceCplaneFileActionUploadResponseDTO{
		FileName: name, Sha256: res.Current.Digest, Size: uint64(res.Current.Size), Replaced: res.Replaced,
	}, nil
}

func (h *Handlers) Get(ctx context.Context, req *pbaccess.ResourceCplaneFileActionGetArgsDTO) (*pbaccess.ResourceCplaneFileActionGetResponseDTO, error) {
	name, err := CleanName(req.FileName)
	if err != nil {
		return nil, err
	}
	e, ok := h.Store.Stat(name)
	if !ok {
		return nil, fmt.Errorf("cplane file %q not found", name)
	}
	history := make([]string, 0, len(e.History))
	for _, d := range e.History {
		history = append(history, fmt.Sprintf("%s size=%d uploaded_at=%s uploaded_by=%s", d.Digest, d.Size, d.UploadedAt.Format(time.RFC3339), d.UploadedBy))
	}
	return &pbaccess.ResourceCplaneFileActionGetResponseDTO{
		FileName:   name,
		Sha256:     e.Current.Digest,
		Size:       uint64(e.Current.Size),
		UploadedAt: e.Current.UploadedAt.Format(time.RFC3339),
		UploadedBy: e.Current.UploadedBy,
		History:    history,
	}, nil
}

func (h *Handlers) Download(ctx context.Context, req *pbaccess.ResourceCplaneFileActionDownloadArgsDTO) (*pbaccess.ResourceCplaneFileActionDownloadResponseDTO, error) {
	name, err := CleanName(req.FileName)
	if err != nil {
		return nil, err
	}
	content, d, err := h.Store.ReadVersion(name, req.Sha256)
	if err != nil {
		return nil, err
	}
	if h.Logger != nil {
		h.Logger.Info("cplane file downloaded", "common_name", caller(ctx), "file", name, "digest", d.Digest)
	}
	return &pbaccess.ResourceCplaneFileActionDownloadResponseDTO{FileName: name, Sha256: d.Digest, Size: uint64(d.Size), Content: content}, nil
}

func (h *Handlers) Restore(ctx context.Context, req *pbaccess.ResourceCplaneFileActionRestoreArgsDTO) (*pbaccess.ResourceCplaneFileActionRestoreResponseDTO, error) {
	name, err := CleanName(req.FileName)
	if err != nil {
		return nil, err
	}
	res, err := h.Store.Restore(name, req.Sha256, caller(ctx), PutCondition{ExpectDigest: req.ExpectDigest}, h.guard)
	if err != nil {
		return nil, err
	}
	return &pbaccess.ResourceCplaneFileActionRestoreResponseDTO{FileName: name, Sha256: res.Current.Digest, Replaced: res.Replaced}, nil
}

func (h *Handlers) List(ctx context.Context, _ *pbaccess.ResourceCplaneFileActionListArgsDTO) (*pbaccess.ResourceCplaneFileActionListResponseDTO, error) {
	return &pbaccess.ResourceCplaneFileActionListResponseDTO{Files: h.Store.Names()}, nil
}

func (h *Handlers) Delete(ctx context.Context, req *pbaccess.ResourceCplaneFileActionDeleteArgsDTO) (*pbaccess.ResourceCplaneFileActionDeleteResponseDTO, error) {
	name, err := CleanName(req.FileName)
	if err != nil {
		return nil, err
	}
	inUse := func(name string) error {
		if h.InUse != nil {
			if refs := h.InUse(name); len(refs) > 0 {
				return fmt.Errorf("cplane file %q is in use by %s", name, strings.Join(refs, ", "))
			}
		}
		return nil
	}
	if err := h.Store.Delete(name, inUse); err != nil {
		return nil, err
	}
	return &pbaccess.ResourceCplaneFileActionDeleteResponseDTO{FileName: name}, nil
}

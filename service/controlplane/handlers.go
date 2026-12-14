// Package controlplane backs ControlPlaneService: facts about the control plane
// process itself. version returns the CP's own build, the counterpart of the
// revision each dataplane_node row carries.
package controlplane

import (
	"context"

	"github.com/on-keyday/kscale/internal/buildinfo"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

type Handlers struct {
	pb.UnimplementedControlPlaneServiceServer
	// Build returns the running binary's build. nil = buildinfo.Read (tests set it).
	Build func() buildinfo.Info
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

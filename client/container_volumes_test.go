package client

import (
	"context"
	"strings"
	"testing"

	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

// fakeVolumes answers only the volume calls; the embedded nil interface panics on any other.
type fakeVolumes struct {
	pb.ContainerServiceClient
	listed  *pbaccess.ResourceContainerActionVolumesArgsDTO
	deleted *pbaccess.ResourceContainerActionDeleteVolumeArgsDTO
}

func (f *fakeVolumes) Volumes(_ context.Context, req *pbaccess.ResourceContainerActionVolumesArgsDTO) (*pbaccess.ResourceContainerActionVolumesResponseDTO, error) {
	f.listed = req
	return &pbaccess.ResourceContainerActionVolumesResponseDTO{Entries: []string{"n1 data: orphaned"}}, nil
}

func (f *fakeVolumes) DeleteVolume(_ context.Context, req *pbaccess.ResourceContainerActionDeleteVolumeArgsDTO) (*pbaccess.ResourceContainerActionDeleteVolumeResponseDTO, error) {
	f.deleted = req
	return &pbaccess.ResourceContainerActionDeleteVolumeResponseDTO{Note: "n1: volume data deleted"}, nil
}

// The cli's ops reach the right call with their arguments, and print its answer.
func TestContainerVolumeOps(t *testing.T) {
	f := &fakeVolumes{}
	args := map[string]string{"volume": "data", "node": "n1"}
	out, err := DispatchContainer(context.Background(), f, "volumes", args)
	if err != nil || !strings.Contains(out, "n1 data: orphaned") {
		t.Errorf("volumes: %q, %v", out, err)
	}
	if f.listed == nil || f.listed.Volume != "data" || f.listed.Node != "n1" || f.deleted != nil {
		t.Fatalf("volumes sent %+v, delete %+v", f.listed, f.deleted)
	}
	out, err = DispatchContainer(context.Background(), f, "delete-volume", args)
	if err != nil || !strings.Contains(out, "volume data deleted") {
		t.Errorf("delete-volume: %q, %v", out, err)
	}
	if f.deleted == nil || f.deleted.Volume != "data" || f.deleted.Node != "n1" {
		t.Fatalf("delete-volume sent %+v", f.deleted)
	}
}

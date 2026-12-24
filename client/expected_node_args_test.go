package client

import (
	"context"
	"errors"
	"strings"
	"testing"

	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

// fakeExpectedNode is a typed ExpectedNodeService client that records what apply
// received instead of reaching the control plane.
type fakeExpectedNode struct {
	pb.ExpectedNodeServiceClient // the RPCs not faked below
	applied                      *pbaccess.ResourceExpectedNodeActionApplyArgsDTO
}

func (f *fakeExpectedNode) Apply(_ context.Context, dto *pbaccess.ResourceExpectedNodeActionApplyArgsDTO) (*pbaccess.ResourceExpectedNodeActionApplyResponseDTO, error) {
	f.applied = dto
	return &pbaccess.ResourceExpectedNodeActionApplyResponseDTO{CommonName: dto.CommonName}, nil
}

func (f *fakeExpectedNode) List(context.Context, *pbaccess.ResourceExpectedNodeActionListArgsDTO) (*pbaccess.ResourceExpectedNodeActionListResponseDTO, error) {
	return nil, errors.New("unused in this test")
}

func (f *fakeExpectedNode) Delete(context.Context, *pbaccess.ResourceExpectedNodeActionDeleteArgsDTO) (*pbaccess.ResourceExpectedNodeActionDeleteResponseDTO, error) {
	return nil, errors.New("unused in this test")
}

func (f *fakeExpectedNode) Get(context.Context, *pbaccess.ResourceExpectedNodeActionGetArgsDTO) (*pbaccess.ResourceExpectedNodeActionGetResponseDTO, error) {
	return nil, errors.New("unused in this test")
}

func (f *fakeExpectedNode) Retire(context.Context, *pbaccess.ResourceExpectedNodeActionRetireArgsDTO) (*pbaccess.ResourceExpectedNodeActionRetireResponseDTO, error) {
	return nil, errors.New("unused in this test")
}

// cpu_reserved_millicores is a uint32 arg. A negative value, or one past 2^32,
// must be refused when the dispatch binds it: parsing it with ParseInt and
// casting to uint32 accepted -1 as 4294967295 (and any value past 2^32 as its
// wrap), so the bad reservation reached the store instead of being rejected.
func TestExpectedNodeApplyRefusesCPUReservationOutsideUint32(t *testing.T) {
	for _, v := range []string{"-1", "4294967796"} {
		f := &fakeExpectedNode{}
		_, err := DispatchExpectedNode(context.Background(), f, "apply", map[string]string{
			"common_name":             "node1",
			"dp_type":                 "l4lb",
			"cpu_reserved_millicores": v,
		})
		if err == nil {
			t.Fatalf("apply with cpu_reserved_millicores=%s: accepted; want refusal", v)
		}
		if !strings.Contains(err.Error(), "cpu_reserved_millicores") {
			t.Fatalf("apply with cpu_reserved_millicores=%s: error %q does not name the arg", v, err)
		}
		if f.applied != nil {
			t.Fatalf("apply with cpu_reserved_millicores=%s reached the RPC as %d; want no RPC call", v, f.applied.CpuReservedMillicores)
		}
	}

	// A value the field can hold still binds unchanged.
	f := &fakeExpectedNode{}
	if _, err := DispatchExpectedNode(context.Background(), f, "apply", map[string]string{
		"common_name":             "node1",
		"dp_type":                 "l4lb",
		"cpu_reserved_millicores": "2000",
	}); err != nil {
		t.Fatalf("apply with cpu_reserved_millicores=2000: %v", err)
	}
	if f.applied == nil || f.applied.CpuReservedMillicores != 2000 {
		t.Fatalf("apply with cpu_reserved_millicores=2000: DTO = %+v; want CpuReservedMillicores 2000", f.applied)
	}
}

package client

import (
	"context"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/rpc"
	"github.com/on-keyday/objtrsf/trsf/mock"
)

// unorderedAuthority and unorderedMtu answer `list` in an order that changes from
// call to call — what a store backed by a Go map does (the CA cert map behind
// `authority list` is one). DumpDesired must not let that order reach the dump.
type unorderedAuthority struct {
	pb.UnimplementedUserHierarchyAuthorityServiceServer
	names []string
	calls int
}

func (s *unorderedAuthority) List(_ context.Context, _ *pbaccess.ResourceUserHierarchyAuthorityActionListArgsDTO) (*pbaccess.ResourceUserHierarchyAuthorityActionListResponseDTO, error) {
	s.calls++
	names := slices.Clone(s.names)
	if s.calls%2 == 0 {
		slices.Reverse(names)
	}
	items := make([]*pbaccess.ResourceUserHierarchyAuthorityActionGetResponseDTO, 0, len(names))
	for _, n := range names {
		items = append(items, &pbaccess.ResourceUserHierarchyAuthorityActionGetResponseDTO{AuthorityName: n, IsLeaf: true})
	}
	return &pbaccess.ResourceUserHierarchyAuthorityActionListResponseDTO{Items: items}, nil
}

type unorderedMtu struct {
	pb.UnimplementedMtuServiceServer
	nodes []string
	calls int
}

func (s *unorderedMtu) List(_ context.Context, _ *pbaccess.ResourceMtuActionListArgsDTO) (*pbaccess.ResourceMtuActionListResponseDTO, error) {
	s.calls++
	nodes := slices.Clone(s.nodes)
	if s.calls%2 == 0 {
		slices.Reverse(nodes)
	}
	items := make([]*pbaccess.ResourceMtuActionGetResponseDTO, 0, len(nodes))
	for _, n := range nodes {
		items = append(items, &pbaccess.ResourceMtuActionGetResponseDTO{Node: n, Mtu: "1500"})
	}
	return &pbaccess.ResourceMtuActionListResponseDTO{Items: items}, nil
}

// Two `--dump`s of one unchanged control plane have to be byte-identical: they are
// diffed against each other to check a seed applied idempotently and to review what
// changed between releases. The dump's entries are therefore ordered — resources by
// dumpOrder, each resource's entries by their key — whatever order a `list` answers in.
func TestDumpOrderIsStableAcrossCalls(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	clientT, serverT := mock.SetupClientServerEx(t, slog.LevelWarn)
	mock.BackgroundIO(t, clientT, serverT)

	authNames := []string{"net.dp.system", "gpu1.net.dp.system", "a.ca.admin"}
	mtuNodes := []string{"pop1", "l4b", "l4a"}
	mgr := rpc.NewRPCManager()
	pb.RegisterUserHierarchyAuthorityServiceServer(mgr, &unorderedAuthority{names: authNames})
	pb.RegisterMtuServiceServer(mgr, &unorderedMtu{nodes: mtuNodes})

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	go func() {
		for {
			conn, err := serverT.AcceptBidirectionalStream(ctx)
			if err != nil {
				return
			}
			go func() {
				magic, err := rpc.DecodeMagic(ctx, conn)
				if err != nil || magic != rpc.StreamMagicRPCS {
					conn.CloseBoth()
					return
				}
				mgr.HandleService(ctx, logger, conn)
			}()
		}
	}()
	src := rpc.NewTrsfStreamSource(clientT, logger)

	first, err := DumpDesired(ctx, src)
	if err != nil {
		t.Fatalf("first dump: %v", err)
	}
	second, err := DumpDesired(ctx, src)
	if err != nil {
		t.Fatalf("second dump: %v", err)
	}
	if first != second {
		t.Fatalf("two dumps of one unchanged CP differ:\n--- first ---\n%s--- second ---\n%s", first, second)
	}

	for _, tc := range []struct {
		resource, key string
		want          []string
	}{
		{"authority", "authority_name", authNames},
		{"mtu", "node", mtuNodes},
	} {
		want := slices.Clone(tc.want)
		slices.Sort(want)
		if got := dumpKeys(t, first, tc.resource, tc.key); !slices.Equal(got, want) {
			t.Errorf("%s entries = %v, want them ordered by %s (%v)\n%s", tc.resource, got, tc.key, want, first)
		}
	}
}

type listedContainers struct {
	pb.UnimplementedContainerServiceServer
}

func (*listedContainers) List(context.Context, *pbaccess.ResourceContainerActionListArgsDTO) (*pbaccess.ResourceContainerActionListResponseDTO, error) {
	return &pbaccess.ResourceContainerActionListResponseDTO{Items: []*pbaccess.ResourceContainerActionGetResponseDTO{{Name: "a", Node: "*", Image: "registry.example/a"}}}, nil
}

// A dump has the image policies before the containers. Applied in that order, the
// containers are checked against them; the other way round a container that they
// do not allow would be declared.
func TestDumpHasImagePoliciesBeforeContainers(t *testing.T) {
	ctx, src, st := startSetCP(t)
	if _, err := st.images.Apply(ctx, &pbaccess.ResourceImagePolicyActionApplyArgsDTO{Name: "z", Allow: []string{"registry.example/*"}}); err != nil {
		t.Fatal(err)
	}
	dump, err := DumpDesired(ctx, src)
	if err != nil {
		t.Fatal(err)
	}
	policy, container := strings.Index(dump, "- resource: image-policy\n"), strings.Index(dump, "- resource: container\n")
	if policy < 0 || container < 0 || policy > container {
		t.Errorf("image-policy at %d, container at %d:\n%s", policy, container, dump)
	}
}

// dumpKeys is one resource's key values in the order the dump lists its entries.
func dumpKeys(t *testing.T, dump, resource, key string) []string {
	t.Helper()
	var out []string
	in := false
	wanted := "- resource: " + resource
	for _, line := range strings.Split(dump, "\n") {
		if strings.HasPrefix(line, "- resource: ") {
			if in {
				if line == wanted {
					continue // the same resource lists several entries
				}
				return out // the block ended
			}
			in = line == wanted
			continue
		}
		if in {
			if v, ok := strings.CutPrefix(line, "  "+key+": "); ok {
				out = append(out, strings.Trim(strings.TrimSpace(v), `"`))
			}
		}
	}
	if !in {
		t.Fatalf("the dump holds no `resource: %s` entry:\n%s", resource, dump)
	}
	return out
}

package reconcile

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/on-keyday/kscale/consts"
	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/rpc"
	"github.com/on-keyday/kscale/service/bgpspeaker"
	"github.com/on-keyday/kscale/service/openport"
	"github.com/on-keyday/kscale/service/sourceblock"
	"github.com/on-keyday/kscale/service/vip"
)

// startableL4lb is an l4lb agent that counts its starts. It has SetSourceBlocks, which
// fails, unless without leaves that out.
type startableL4lb struct {
	pb.UnimplementedDataplaneServiceServer
	starts atomic.Int32
}

func (f *startableL4lb) StartDataplane(context.Context, *wkt.Empty) (*wkt.Empty, error) {
	f.starts.Add(1)
	return &wkt.Empty{}, nil
}

func (f *startableL4lb) SetSourceBlocks(context.Context, *pb.DataplaneServiceSetSourceBlocksRequest) (*wkt.Empty, error) {
	return nil, errors.New("map full")
}

// without registers a service but for one method: an agent from before it.
type without struct {
	rpc.Registry
	method string
}

func (w without) RegisterMethod(service, method string, h rpc.MethodHandler) {
	if method != w.method {
		w.Registry.RegisterMethod(service, method, h)
	}
}

// TestNodeStartOfAnOlderAgent starts a declared l4lb whose agent lacks an RPC that a
// declaration needs. It starts without the feature where that takes nothing away from a
// VIP, and the declaration stays an error of the node.
func TestNodeStartOfAnOlderAgent(t *testing.T) {
	const cn = "s1.l4lb.dp.system.kscale.local"
	logger := slog.New(slog.DiscardHandler)
	type env struct {
		ctx    context.Context
		b      *dpbroker.Broker
		status *Status
	}
	declareBlock := func(t *testing.T, e env) {
		store := sourceblock.New()
		svc := &sourceblock.Service{Handlers: store}
		SourceBlocks(e.ctx, store, nil, svc.Protected, e.b, e.status, nil, logger, nil, time.Hour)
		if _, err := svc.Apply(e.ctx, &pbaccess.ResourceSourceBlockActionApplyArgsDTO{Prefix: "203.0.113.7", ExpiresAt: "1h", Reason: "test"}); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name     string
		lacks    string
		resource string
		declare  func(*testing.T, env)
		starts   bool
	}{
		{"source_block declared", "SetSourceBlocks", "source_block", declareBlock, true},
		{"source_block asked for by a popcache", "SetSourceBlocks", "source_block", func(t *testing.T, e env) {
			store := sourceblock.New()
			protected := sourceblock.Protect(nil, nil)
			verdicts := sourceblock.NewVerdicts(protected, func() map[uint32]bool { return map[uint32]bool{1: true} })
			pop := &verdictPopcache{}
			pop.set(&pb.SourceVerdict{Address: "203.0.113.7", ExpiresUnix: time.Now().Add(time.Hour).Unix(), ModuleId: 1})
			servePeer(t, e.b, "popcache", "s2.popcache.dp.system.kscale.local", func(m *rpc.RPCManager) { pb.RegisterPopcacheControlServiceServer(m, pop) })
			SourceBlocks(e.ctx, store, verdicts, protected, e.b, e.status, nil, logger, nil, 10*time.Millisecond)
			SourceVerdicts(e.ctx, verdicts, store, e.b, logger, nil, 10*time.Millisecond)
		}, true},
		{"bgp_speaker", "SetBgpSpeaker", "bgp_speaker", func(t *testing.T, e env) {
			store := bgpspeaker.New()
			BgpSpeakers(e.ctx, store, vip.NewStore(), nil, e.b, e.status, 0, logger, time.Hour)
			if _, err := (&bgpspeaker.Service{Handlers: store}).Apply(e.ctx, &pbaccess.ResourceBgpSpeakerActionApplyArgsDTO{Node: "l4lb/*", Peer: "192.0.2.1", LocalAs: 64497, PeerAs: 64496}); err != nil {
				t.Fatal(err)
			}
		}, true},
		// It would forward the ports that the operator closed.
		{"port_filter", "SetPortFilter", "port_filter", func(t *testing.T, e env) {
			vips := vip.NewStore()
			PortFilter(e.ctx, vips, openport.New(), e.b, e.status, logger, time.Hour)
			if _, err := (&vip.Handlers{Store: vips}).Apply(e.ctx, &pbaccess.ResourceVipActionApplyArgsDTO{Vip: "192.0.2.10", PortFilter: true}); err != nil {
				t.Fatal(err)
			}
		}, false},
		// Not an older agent: any other failure holds the start back.
		{"source_block fails", "", "source_block", declareBlock, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := env{t.Context(), dpbroker.New(), NewStatus()}
			agent := &startableL4lb{}
			servePeer(t, e.b, "l4lb", cn, func(m *rpc.RPCManager) {
				pb.RegisterDataplaneServiceServer(without{m, tc.lacks}, agent)
			})
			tc.declare(t, e)
			for deadline := time.Now().Add(10 * time.Second); e.status.NodeError(tc.resource, cn) == nil; time.Sleep(5 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatalf("no %s error was recorded", tc.resource)
				}
			}
			store := &fakeRunStore{items: []*pbaccess.ResourceExpectedNodeActionGetResponseDTO{desired(cn, RunStateRunning, 1)}}
			c := NodeRun(e.ctx, store, e.b, func(string) consts.AppStatus { return consts.AppStatusInitialized }, func(*peer.Peer) string { return "" }, e.status, logger, time.Hour)
			c.Evaluate(e.ctx)
			if got := agent.starts.Load() == 1; got != tc.starts {
				t.Errorf("started: %v, want %v (node_run: %v)", got, tc.starts, e.status.NodeError(NodeRunResource, cn))
			}
			// Started or not, `node list`, the alerts and the apply say what does not work.
			if errs := strings.Join(e.status.ErrorsForNode(cn), "\n"); !strings.Contains(errs, tc.resource+": ") {
				t.Errorf("reconcile errors %q, want one of %s", errs, tc.resource)
			}
			if err := e.status.ResourceError(tc.resource); err == nil {
				t.Errorf("the apply of %s would report success", tc.resource)
			}
		})
	}
}

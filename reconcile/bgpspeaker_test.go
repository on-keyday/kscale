package reconcile

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/on-keyday/kscale/dpbroker"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/service/bgpspeaker"
	"github.com/on-keyday/kscale/service/vip"
)

// bgpL4lb serves SetBgpSpeaker and keeps the pushes as strings.
type bgpL4lb struct {
	pb.UnimplementedDataplaneServiceServer
	mu     sync.Mutex
	pushes []string
}

func (f *bgpL4lb) SetBgpSpeaker(_ context.Context, req *pb.DataplaneServiceSetBgpSpeakerRequest) (*wkt.Empty, error) {
	s := "none"
	if sp := req.Speaker; sp != nil {
		s = fmt.Sprintf("%s %d->%d med=%d drain=%v", sp.Peer, sp.LocalAs, sp.PeerAs, sp.Med, sp.Drain)
	}
	f.mu.Lock()
	f.pushes = append(f.pushes, s+" vips="+strings.Join(req.Vips, ","))
	f.mu.Unlock()
	return &wkt.Empty{}, nil
}

func (f *bgpL4lb) last() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.pushes) == 0 {
		return ""
	}
	return f.pushes[len(f.pushes)-1]
}

func (f *bgpL4lb) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.pushes)
}

// TestBgpSpeakersReconcile: each l4lb gets its most specific entry (or none)
// and the desired VIP set, on a change of either store, inside the apply call.
func TestBgpSpeakersReconcile(t *testing.T) {
	ctx := t.Context()
	b := dpbroker.New()
	s1, s2 := &bgpL4lb{}, &bgpL4lb{}
	serveL4lb(t, b, "s1.l4lb.dp.system.kscale.local", s1)
	serveL4lb(t, b, "s2.l4lb.dp.system.kscale.local", s2)

	store := bgpspeaker.New()
	svc := &bgpspeaker.Service{Handlers: store}
	vips := vip.NewStore()
	vipH := &vip.Handlers{Store: vips}
	vipPushes := 0
	vips.OnChange(func() { vipPushes++ }) // another subscriber (the UpdateVip loop) keeps its notification
	BgpSpeakers(ctx, store, vips, nil, b, NewStatus(), 0, slog.New(slog.NewTextHandler(io.Discard, nil)), time.Hour)

	apply := func(node, peerAddr string, med uint32, drain bool) {
		t.Helper()
		if _, err := svc.Apply(ctx, &pbaccess.ResourceBgpSpeakerActionApplyArgsDTO{Node: node, Peer: peerAddr, LocalAs: 64497, PeerAs: 64496, Med: med, Drain: drain}); err != nil {
			t.Fatal(err)
		}
	}
	// expect: the last push. Pushes on a bgp_speaker change run inside apply;
	// those on a VIP change run in the background, hence the wait.
	expect := func(step string, f *bgpL4lb, want string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for f.last() != want {
			if time.Now().After(deadline) {
				t.Fatalf("%s: last push %q, want %q", step, f.last(), want)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}

	if _, err := vipH.Apply(ctx, &pbaccess.ResourceVipActionApplyArgsDTO{Vip: "203.0.113.10"}); err != nil {
		t.Fatal(err)
	}
	expect("vip only", s1, "none vips=203.0.113.10")
	if vipPushes != 1 { // its callback ran inside the apply
		t.Fatalf("the other vip subscriber was notified %d times", vipPushes)
	}

	apply("l4lb/*", "198.51.100.1", 0, false)
	expect("group entry", s1, "198.51.100.1:179 64497->64496 med=0 drain=false vips=203.0.113.10")
	expect("group entry", s2, "198.51.100.1:179 64497->64496 med=0 drain=false vips=203.0.113.10")

	apply("s2", "198.51.100.1:179", 10, true)
	expect("node entry wins", s2, "198.51.100.1:179 64497->64496 med=10 drain=true vips=203.0.113.10")
	n1, n2 := s1.count(), s2.count()
	apply("s2", "198.51.100.1", 10, true) // another spelling of the same peer: the same requests
	if s1.count() != n1 || s2.count() != n2 {
		t.Fatal("an unchanged request was pushed again")
	}

	// Two entries of equal specificity for s2: the smaller selector wins, on
	// every round.
	apply("l4lb/s2", "198.51.100.1", 30, false)
	expect("tie broken", s2, "198.51.100.1:179 64497->64496 med=30 drain=false vips=203.0.113.10")
	n2 = s2.count()
	for range 5 {
		apply("l4lb/*", "198.51.100.1", 0, false) // a store change: a reconcile round
	}
	if s2.count() != n2 {
		t.Fatalf("tie re-pushed: %q", s2.last())
	}
	if _, err := store.Delete(ctx, &pbaccess.ResourceBgpSpeakerActionDeleteArgsDTO{Node: "l4lb/s2"}); err != nil {
		t.Fatal(err)
	}
	expect("tie gone", s2, "198.51.100.1:179 64497->64496 med=10 drain=true vips=203.0.113.10")

	if _, err := vipH.Delete(ctx, &pbaccess.ResourceVipActionDeleteArgsDTO{Vip: "203.0.113.10"}); err != nil {
		t.Fatal(err)
	}
	expect("vip deleted", s1, "198.51.100.1:179 64497->64496 med=0 drain=false vips=")

	if _, err := store.Delete(ctx, &pbaccess.ResourceBgpSpeakerActionDeleteArgsDTO{Node: "l4lb/*"}); err != nil {
		t.Fatal(err)
	}
	expect("group entry deleted", s1, "none vips=")
	expect("node entry stays", s2, "198.51.100.1:179 64497->64496 med=10 drain=true vips=")
}

func TestBgpSpeakerApplyRefuses(t *testing.T) {
	svc := &bgpspeaker.Service{Handlers: bgpspeaker.New()}
	for name, req := range map[string]*pbaccess.ResourceBgpSpeakerActionApplyArgsDTO{
		"no node":        {Peer: "198.51.100.1", LocalAs: 64497, PeerAs: 64496},
		"host name peer": {Node: "l4lb/*", Peer: "router.example", LocalAs: 64497, PeerAs: 64496},
		"IPv6 peer":      {Node: "l4lb/*", Peer: "2001:db8::1", LocalAs: 64497, PeerAs: 64496},
		"4-octet AS":     {Node: "l4lb/*", Peer: "198.51.100.1", LocalAs: 4200000000, PeerAs: 64496},
		"no peer AS":     {Node: "l4lb/*", Peer: "198.51.100.1", LocalAs: 64497},
		"hold 1":         {Node: "l4lb/*", Peer: "198.51.100.1", LocalAs: 64497, PeerAs: 64496, HoldTime: 1},
		"bfd 20 ms":      {Node: "l4lb/*", Peer: "198.51.100.1", LocalAs: 64497, PeerAs: 64496, BfdInterval: 20},
		"other dp type":  {Node: "popcache/*", Peer: "198.51.100.1", LocalAs: 64497, PeerAs: 64496},
		"spaces":         {Node: " s2", Peer: "198.51.100.1", LocalAs: 64497, PeerAs: 64496},
	} {
		if _, err := svc.Apply(context.Background(), req); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if items := svc.Desired(); len(items) != 0 {
		t.Fatalf("refused applies stored %v", items)
	}
}

// TestBgpSpeakerRequestBFD: the BFD timers reach the node, and a change of one alone is
// pushed.
func TestBgpSpeakerRequestBFD(t *testing.T) {
	seen := map[string]bool{}
	for _, tc := range [][2]uint32{{0, 0}, {300, 0}, {300, 5}, {500, 5}} {
		it := &pbaccess.ResourceBgpSpeakerActionGetResponseDTO{Node: "s2", Peer: "198.51.100.1:179", BfdInterval: tc[0], BfdDetectMult: tc[1]}
		req := bgpSpeakerRequest([]*pbaccess.ResourceBgpSpeakerActionGetResponseDTO{it}, nil, func(string) int { return 3 })
		if req.Speaker.BfdInterval != tc[0] || req.Speaker.BfdDetectMult != tc[1] {
			t.Errorf("%v: request %+v", tc, req.Speaker)
		}
		seen[bgpSpeakerFingerprint(req)] = true
	}
	if len(seen) != 4 {
		t.Errorf("4 declarations have %d fingerprints: %v", len(seen), seen)
	}
}

// TestBgpSpeakerRequestTieBreak: of two entries equally specific for a node,
// the smaller selector wins whatever order the store lists them in.
func TestBgpSpeakerRequestTieBreak(t *testing.T) {
	a := &pbaccess.ResourceBgpSpeakerActionGetResponseDTO{Node: "l4lb/s2", Peer: "198.51.100.1:179", Med: 30}
	b := &pbaccess.ResourceBgpSpeakerActionGetResponseDTO{Node: "s2", Peer: "198.51.100.1:179", Med: 10}
	spec := func(string) int { return 3 }
	for _, items := range [][]*pbaccess.ResourceBgpSpeakerActionGetResponseDTO{{a, b}, {b, a}} {
		if req := bgpSpeakerRequest(items, nil, spec); req.Speaker == nil || req.Speaker.Med != 30 {
			t.Fatalf("order %s,%s: picked %+v", items[0].Node, items[1].Node, req.Speaker)
		}
	}
}

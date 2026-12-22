package reconcile

import (
	"context"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/on-keyday/kscale/dpbroker"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/rpc"
	"github.com/on-keyday/kscale/service/edgesite"
)

// fakePopcache serves SetSites and fails the sites in missing.
type fakePopcache struct {
	pb.UnimplementedPopcacheControlServiceServer
	mu      sync.Mutex
	sites   []string
	missing map[string]bool
}

func (f *fakePopcache) SetSites(_ context.Context, req *pb.PopcacheControlServiceSetSitesRequest) (*pb.PopcacheControlServiceSetSitesResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sites = nil
	resp := &pb.PopcacheControlServiceSetSitesResponse{}
	for _, s := range req.Sites {
		f.sites = append(f.sites, s.Hostname+" "+s.CertPath+" "+s.KeyPath)
		if f.missing[s.Hostname] {
			resp.Failures = append(resp.Failures, &pb.EdgeSiteFailure{Hostname: s.Hostname, Reason: "no such file"})
		}
	}
	slices.Sort(f.sites)
	return resp, nil
}

func startEdgeSites(t *testing.T, register func(*rpc.RPCManager)) (*edgesite.Service, *Status) {
	t.Helper()
	b := dpbroker.New()
	servePeer(t, b, "popcache", "p1.popcache.example", register)
	status := NewStatus()
	store := edgesite.New()
	store.ConfirmPush = func(gen uint64) error { return status.ResourceErrorSince(EdgeSiteResource, gen) }
	EdgeSites(t.Context(), store, b, status, slog.New(slog.DiscardHandler), 20*time.Millisecond)
	return &edgesite.Service{Handlers: store, NotLoadedOn: func(h string) []string { return status.Withheld(EdgeSiteResource, h) }}, status
}

func applySite(t *testing.T, s *edgesite.Service, name string) error {
	t.Helper()
	_, err := s.Apply(t.Context(), &pbaccess.ResourceEdgeSiteActionApplyArgsDTO{Hostname: name + ".example", CertPath: name + ".crt", KeyPath: name + ".key"})
	return err
}

// The node gets the full set on every change. A site it cannot load fails that
// site's apply only, leaves the node startable, and is retried until it loads.
func TestEdgeSitesReconcile(t *testing.T) {
	node := &fakePopcache{missing: map[string]bool{"b.example": true}}
	svc, status := startEdgeSites(t, func(mgr *rpc.RPCManager) { pb.RegisterPopcacheControlServiceServer(mgr, node) })
	if err := applySite(t, svc, "b"); err == nil || !strings.Contains(err.Error(), "no such file") {
		t.Fatalf("b: %v", err)
	}
	if err := applySite(t, svc, "a"); err != nil {
		t.Fatalf("a: %v", err)
	}
	node.mu.Lock()
	if want := []string{"a.example a.crt a.key", "b.example b.crt b.key"}; !slices.Equal(node.sites, want) {
		t.Errorf("pushed %v, want %v", node.sites, want)
	}
	node.missing = nil // the files arrive
	node.mu.Unlock()
	if errs := status.ErrorsForNode("p1.popcache.example"); len(errs) != 0 {
		t.Errorf("the node would not be started: %v", errs)
	}
	for end := time.Now().Add(10 * time.Second); len(status.Withheld(EdgeSiteResource, "b.example")) != 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("b is not retried")
		}
	}
	// Nothing is wrong any more, and the node is still told to re-read the files
	// (a renewal); a certificate that fails then is reported.
	node.mu.Lock()
	node.missing = map[string]bool{"a.example": true}
	node.mu.Unlock()
	for end := time.Now().Add(10 * time.Second); len(status.Withheld(EdgeSiteResource, "a.example")) == 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("a is not pushed again")
		}
	}
	for _, h := range []string{"a.example", "b.example"} {
		if _, err := svc.Delete(t.Context(), &pbaccess.ResourceEdgeSiteActionDeleteArgsDTO{Hostname: h}); err != nil {
			t.Fatal(err)
		}
	}
	node.mu.Lock()
	defer node.mu.Unlock()
	if len(node.sites) != 0 {
		t.Errorf("after the deletes the node has %v", node.sites)
	}
}

// An agent without SetSites stays startable, and the apply says what is missing.
func TestEdgeSitesOldAgent(t *testing.T) {
	svc, status := startEdgeSites(t, func(*rpc.RPCManager) {}) // the method is unknown to it
	if err := applySite(t, svc, "a"); err == nil || !strings.Contains(err.Error(), "predates") {
		t.Errorf("apply: %v", err)
	}
	if errs := status.ErrorsForNode("p1.popcache.example"); len(errs) != 0 {
		t.Errorf("the node would not be started: %v", errs)
	}
}

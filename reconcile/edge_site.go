package reconcile

import (
	"context"
	"log/slog"
	"time"

	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/internal/safe"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/rpc"
)

// EdgeSiteResource is the Status key EdgeSites records under.
const EdgeSiteResource = "edge_site"

const edgeSitePushTimeout = 20 * time.Second

// EdgeSiteDesired is the desired-state source EdgeSites reconciles.
type EdgeSiteDesired interface {
	Desired() []*pbaccess.ResourceEdgeSiteActionGetResponseDTO
	OnChange(func())
	Generation() uint64
}

// EdgeSites pushes every popcache node the full set of edge sites
// (PopcacheControlService.SetSites), on desired change and on node connect.
//
// A site whose certificate the node could not load is recorded as withheld, not
// as a failed push: a node with a failed push is not started (node_run), and one
// host's missing certificate must not keep the others from being served.
//
// Every tick pushes the set again, and a push makes the node re-read the files:
// they arrive by another way (acme obtain, node_file), before or after the
// declaration and again at each renewal.
func EdgeSites(ctx context.Context, store EdgeSiteDesired, broker *dpbroker.Broker, status *Status, logger *slog.Logger, tick time.Duration) {
	q := newPushQueue(EdgeSiteResource, status, store.Generation, func(_ string, p *peer.Peer) {
		gen := store.Generation() // before Desired(): the set sent includes every change up to gen
		req := &pb.PopcacheControlServiceSetSitesRequest{}
		for _, it := range store.Desired() {
			req.Sites = append(req.Sites, &pb.EdgeSite{Hostname: it.Hostname, CertPath: it.CertPath, KeyPath: it.KeyPath})
		}
		cn := p.CommonName()
		withheld := map[string]string{}
		// Bounded: a node that never answers must not hold up the tick for the others.
		ctx, cancel := context.WithTimeout(ctx, edgeSitePushTimeout)
		defer cancel()
		resp, err := pb.NewPopcacheControlServiceClient(rpc.NewTrsfStreamSource(p.Streams(), logger)).SetSites(ctx, req)
		switch {
		case isUnimplemented(err):
			// An agent that predates edge_site serves every host with the default
			// certificate; that is no reason not to run it.
			err = nil
			for _, s := range req.Sites {
				withheld[s.Hostname] = "the node's agent predates edge_site"
			}
		case err != nil:
			logger.Error("reconcile edge_site: SetSites failed", "node", cn, "sites", len(req.Sites), "error", err)
		default:
			for _, f := range resp.Failures {
				withheld[f.Hostname] = f.Reason
			}
		}
		if err == nil {
			status.SetWithheld(EdgeSiteResource, cn, gen, withheld)
		}
		status.Record(EdgeSiteResource, cn, gen, time.Now(), err)
	})
	store.OnChange(func() {
		for _, p := range broker.List("popcache") {
			q.Push("popcache", p)
		}
	})
	broker.OnConnect(func(dpType string, p *peer.Peer) {
		if dpbroker.Matches("popcache", dpType) {
			q.Push(dpType, p)
		}
	})
	safe.Go(logger, EdgeSiteResource, func() {
		t := time.NewTicker(tick)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				none := len(store.Desired()) == 0
				for _, p := range broker.List("popcache") {
					if none && status.NodeError(EdgeSiteResource, p.CommonName()) == nil {
						continue // the node has the empty set already
					}
					q.Push("popcache", p)
				}
			}
		}
	})
}

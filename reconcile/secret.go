package reconcile

import (
	"context"
	"log/slog"
	"sort"
	"time"

	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	"github.com/on-keyday/kscale/rpc"
	"github.com/on-keyday/kscale/service/secret"
)

// SecretDesired is the desired-state source the Secret controller reconciles
// (satisfied by secret.Store).
type SecretDesired interface {
	Desired() []secret.Config
	OnChange(func())
	// Generation is the desired state's generation, bumped with every change.
	Generation() uint64
}

// Secret pushes every "*" dataplane node the QUIC-LB configs via
// DataplaneService.SyncSecret, on desired change and on node connect, one request
// per config carrying its config ID. Pushes to one node run one at a time
// (pushQueue).
func Secret(ctx context.Context, store SecretDesired, broker *dpbroker.Broker, status *Status, logger *slog.Logger) {
	q := newPushQueue("secret", status, store.Generation, func(_ string, p *peer.Peer) {
		// Read before Desired(): the set sent includes every change up to gen.
		gen := store.Generation()
		reqs := secretRequests(store.Desired())
		c := pb.NewDataplaneServiceClient(rpc.NewTrsfStreamSource(p.Streams(), logger))
		var pushErr error
		for _, req := range reqs {
			if _, err := c.SyncSecret(ctx, req); err != nil {
				logger.Error("reconcile secret: SyncSecret failed", "node", p.CommonName(), "config_id", req.ConfigId, "accept_only", req.AcceptOnly, "error", err)
				pushErr = err
			}
		}
		status.Record("secret", p.CommonName(), gen, time.Now(), pushErr)
	})
	store.OnChange(func() {
		for _, p := range broker.List("*") {
			q.Push("*", p)
		}
	})
	broker.OnConnect(func(dpType string, p *peer.Peer) {
		if dpbroker.Matches("*", dpType) {
			q.Push(dpType, p) // converge the new node to current desired state
		}
	})
}

// secretRequests orders the configs as a node must receive them: the accept-only
// ones first (by config ID) and the active one last. A node that keeps one key
// (today's l4lb) or that issues only with the active one (popcache) so ends on the
// active config, and once load balancers keep a key per codepoint, they hold every
// key before a server switches to the new one. The active one also names every config
// ID, so that the node's checkpoint drops the keys of deleted secrets. With no secret
// left there is no request: a node keeps the last key until its next connection settles.
func secretRequests(cfgs []secret.Config) []*pb.DataplaneServiceSyncSecretRequest {
	sorted := append([]secret.Config(nil), cfgs...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].AcceptOnly != sorted[j].AcceptOnly {
			return sorted[i].AcceptOnly
		}
		return sorted[i].ConfigID < sorted[j].ConfigID
	})
	out := make([]*pb.DataplaneServiceSyncSecretRequest, len(sorted))
	ids := make([]uint32, len(sorted))
	for i, c := range sorted {
		ids[i] = uint32(c.ConfigID)
		out[i] = &pb.DataplaneServiceSyncSecretRequest{SharedSecret: c.Key, ConfigId: ids[i], AcceptOnly: c.AcceptOnly}
		if !c.AcceptOnly {
			out[i].ConfigIds = ids // filled: the active one is last
		}
	}
	return out
}

package reconcile

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/internal/safe"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	"github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/rpc"
	"github.com/on-keyday/kscale/service/sourceblock"
)

const (
	sourceVerdictRPCTimeout = 3 * time.Second
	// sourceVerdictRetry: a node whose read failed is left alone this long, unless
	// it reconnects. It keeps a hung node from slowing every round, and an agent
	// without the RPC from logging an error each tick.
	sourceVerdictRetry = time.Minute
)

// SourceVerdicts reads from every popcache node, each tick, the addresses its wasm
// modules asked to block (PopcacheControlService.SourceVerdicts, the full set) into
// verdicts, which checks them. If that changed anything it notifies once, and
// SourceBlocks pushes to the l4lbs: the tick is also the least time between two
// pushes that nodes can cause.
//
// The control plane asks; a dataplane node cannot call it. A node that does not
// answer (gone, or an agent without the RPC) keeps the verdicts it had until they
// expire. Its failure is logged and is not part of the reconcile Status, which
// would hold back the node's start (node_run).
func SourceVerdicts(ctx context.Context, verdicts *sourceblock.Verdicts, store *sourceblock.Handlers, broker *dpbroker.Broker, logger *slog.Logger, now func() time.Time, tick time.Duration) {
	if now == nil {
		now = time.Now
	}
	var mu sync.Mutex
	type failure struct {
		p     *peer.Peer
		until time.Time
	}
	failed := map[string]failure{} // by node CN

	round := func() {
		var wg sync.WaitGroup
		changed := false
		for _, p := range broker.List("popcache") {
			mu.Lock()
			f, ok := failed[p.CommonName()]
			mu.Unlock()
			if ok && f.p == p && time.Now().Before(f.until) {
				continue
			}
			wg.Add(1)
			safe.Go(logger, "source-verdicts-read", func() {
				defer wg.Done()
				cn := p.CommonName()
				rctx, cancel := context.WithTimeout(ctx, sourceVerdictRPCTimeout)
				defer cancel()
				resp, err := pb.NewPopcacheControlServiceClient(rpc.NewTrsfStreamSource(p.Streams(), logger)).SourceVerdicts(rctx, &wkt.Empty{})
				mu.Lock()
				defer mu.Unlock()
				if err != nil {
					if ctx.Err() == nil {
						logger.Warn("source verdicts: cannot read a popcache node's", "node", cn, "retry_in", sourceVerdictRetry, "error", err)
					}
					failed[cn] = failure{p, time.Now().Add(sourceVerdictRetry)}
					return
				}
				delete(failed, cn)
				var reported []sourceblock.Reported
				for _, v := range resp.Verdicts[:min(len(resp.Verdicts), sourceblock.MaxReported)] {
					reported = append(reported, sourceblock.Reported{
						Address: v.Address, Expires: time.Unix(v.ExpiresUnix, 0), ModuleID: v.ModuleId, Reason: v.Reason,
					})
				}
				if verdicts.Set(cn, reported, store.Desired(), now()) {
					changed = true
					logger.Info("source verdicts: a popcache node's changed", "node", cn, "reported", len(reported))
				}
			})
		}
		wg.Wait()
		if changed {
			verdicts.Notify()
		}
	}

	safe.Go(logger, "source_verdicts", func() {
		t := time.NewTicker(tick)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				round()
			}
		}
	})
}

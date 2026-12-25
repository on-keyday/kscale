package reconcile

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/on-keyday/kscale/access/audit"
	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/internal/safe"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	"github.com/on-keyday/kscale/rpc"
	"github.com/on-keyday/kscale/service/sourceblock"
)

// sourceBlockPushTimeout bounds one l4lb's push: the loop pushes to one after the
// other, and the reading of verdicts waits for it.
const sourceBlockPushTimeout = 10 * time.Second

// SourceBlocks pushes every l4lb node its FULL set of live source blocks
// (DataplaneService.SetSourceBlocks; sourceblock.Pushable, which re-checks
// protected, and the popcache nodes' verdicts, which SourceVerdicts reads) on a
// change of either, on l4lb (re)connect and on a tick; a node
// gets a push only when its set changed. The tick also deletes expired
// declarations from the store. The l4lb does not need that to stop dropping
// (its XDP compares each entry's deadline), so an l4lb the control plane cannot
// reach still stops at the expiry as its own clock reads it; the deletion keeps
// the declared list to what is in force.
// A failed push is recorded as the l4lb's "source_block" status, which the
// apply of a declaration returns (ConfirmPush). An l4lb whose agent predates
// SetSourceBlocks starts all the same (startableError): kept stopped, it would serve
// nobody, because of one address, which a popcache module may have named. The whole loop runs under one
// lock, so its pushes never overlap. changes (nil = none) records the deletions.
func SourceBlocks(ctx context.Context, store *sourceblock.Handlers, verdicts *sourceblock.Verdicts, protected sourceblock.ProtectedFunc, broker *dpbroker.Broker, status *Status, changes audit.ChangeAudit, logger *slog.Logger, now func() time.Time, tick time.Duration) {
	if now == nil {
		now = time.Now
	}
	var mu sync.Mutex
	pushed := map[string]string{} // l4lb CN -> fingerprint of the last successful push

	reconcile := func() {
		mu.Lock()
		defer mu.Unlock()
		gen := store.Generation() // before Desired(): the set sent includes every change up to gen
		req := sourceBlockRequest(store, verdicts, protected, now())
		fp := sourceBlockFingerprint(req)
		for _, p := range broker.List("l4lb") {
			cn := p.CommonName()
			if last, ok := pushed[cn]; ok && last == fp {
				continue
			}
			c := pb.NewDataplaneServiceClient(rpc.NewTrsfStreamSource(p.Streams(), logger))
			pctx, cancel := context.WithTimeout(ctx, sourceBlockPushTimeout)
			_, err := c.SetSourceBlocks(pctx, req)
			cancel()
			if len(req.Blocks) == 0 && isUnimplemented(err) {
				err = nil // an agent without source blocks: nothing is blocked, as asked
			}
			err = startableIfOlder(err)
			status.Record("source_block", cn, gen, time.Now(), err)
			if err != nil {
				delete(pushed, cn) // retried on the next tick
				logger.Error("reconcile source_block: SetSourceBlocks failed", "node", cn, "blocks", len(req.Blocks), "error", err)
				continue
			}
			pushed[cn] = fp
			logger.Info("reconcile source_block: pushed source blocks", "node", cn, "blocks", len(req.Blocks))
		}
	}

	store.OnChange(reconcile)
	if verdicts != nil {
		verdicts.OnChange(reconcile)
	}
	broker.OnConnect(func(dpType string, p *peer.Peer) {
		if dpType != "l4lb" {
			return
		}
		mu.Lock()
		delete(pushed, p.CommonName()) // a reconnected l4lb may have restarted: push again
		mu.Unlock()
		reconcile()
	})

	safe.Go(logger, "source_block", func() {
		t := time.NewTicker(tick)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				// A deletion notifies the store, which runs reconcile; the
				// explicit call covers a tick with nothing to delete (an entry
				// that expired since the last push is left out of the set by
				// sourceBlockRequest either way).
				for _, prefix := range sourceblock.RemoveExpired(ctx, store, now()) {
					audit.RecordUngated(changes, audit.ChangeRecord{Resource: "source_block", Action: "delete", Key: prefix, Cause: "expired"})
				}
				reconcile()
			}
		}
	})
}

// sourceBlockRequest is the push: the declared blocks live and pushable at now, and
// the verdicts (nil = none) beside them.
func sourceBlockRequest(store *sourceblock.Handlers, verdicts *sourceblock.Verdicts, protected sourceblock.ProtectedFunc, now time.Time) *pb.DataplaneServiceSetSourceBlocksRequest {
	live, _ := sourceblock.Pushable(store.Desired(), now, protected.Now().Ranges)
	live = verdicts.AddTo(live, now)
	req := &pb.DataplaneServiceSetSourceBlocksRequest{}
	for _, b := range live {
		req.Blocks = append(req.Blocks, &pb.SourceBlock{Prefix: b.Prefix.String(), ExpiresUnix: b.Expires.Unix()})
	}
	return req
}

func sourceBlockFingerprint(req *pb.DataplaneServiceSetSourceBlocksRequest) string {
	var b strings.Builder
	for _, s := range req.Blocks {
		fmt.Fprintf(&b, "%s@%d;", s.Prefix, s.ExpiresUnix)
	}
	return b.String()
}

package reconcile

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/internal/safe"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/rpc"
)

// BgpSpeakerDesired is the bgp_speaker store the loop reads.
type BgpSpeakerDesired interface {
	Desired() []*pbaccess.ResourceBgpSpeakerActionGetResponseDTO
	OnChange(func())
	Generation() uint64
}

// BgpVipSource is the desired VIP set (the vip store).
type BgpVipSource interface {
	Desired() []*pbaccess.ResourceVipActionGetResponseDTO
	OnChange(func())
}

// BgpSpeakers pushes every l4lb node its BGP session — the bgp_speaker entry
// whose node selector matches it most specifically (node > "l4lb/*" > "*"), or
// none — together with the desired VIP set (DataplaneService.SetBgpSpeaker). The
// VIPs ride along because UpdateVip only adds: from this set the node learns
// that a VIP was deleted and withdraws its route. An l4lb no entry matches gets
// a push without a session, which stops a speaker it runs (an entry deleted
// while it was away) and is a no-op otherwise.
//
// It pushes on a change of either store, on l4lb (re)connect, and on a tick
// that retries failed pushes; a node gets a push only when its request
// changed. An l4lb in maintenance (drains) is pushed its session with the drain
// flag set while others stand in for it, or with the VIPs only it announces while
// they stand in for the rest (bgpDrain). A failed push is recorded as the node's
// "bgp_speaker" status, which apply returns (ConfirmPush). An l4lb whose agent predates
// SetBgpSpeaker starts all the same (startableError): it announces nothing itself, and
// serves what reaches it by another way. The loop runs under one
// lock, so its pushes never overlap.
func BgpSpeakers(ctx context.Context, store BgpSpeakerDesired, vips BgpVipSource, drains *NodeDrains, broker *dpbroker.Broker, status *Status, startupGrace time.Duration, logger *slog.Logger, tick time.Duration) {
	bgpSpeakersLoop(ctx, store, vips, newBgpDrain(drains, startupGrace, time.Now), broker, status, logger, tick)
}

func bgpSpeakersLoop(ctx context.Context, store BgpSpeakerDesired, vips BgpVipSource, drain *bgpDrain, broker *dpbroker.Broker, status *Status, logger *slog.Logger, tick time.Duration) {
	var mu sync.Mutex
	pushed := map[string]string{} // l4lb CN -> fingerprint of the last successful push

	reconcile := func() {
		mu.Lock()
		defer mu.Unlock()
		gen := store.Generation() // before Desired(): the push includes every change up to gen
		items := store.Desired()
		var vipList []string
		for _, v := range vips.Desired() {
			vipList = append(vipList, v.Vip)
		}
		peers := broker.List("l4lb")
		var l4lbs []string
		for _, p := range peers {
			l4lbs = append(l4lbs, p.CommonName())
		}
		for _, p := range peers {
			cn := p.CommonName()
			req := bgpSpeakerRequest(items, vipList, func(sel string) int { return broker.MatchSpecificity(sel, "l4lb", p) })
			told := bgpTold{}
			if req.Speaker != nil {
				withdraw, keep, wait := drain.decide(cn, l4lbs, vipList)
				if wait && !req.Speaker.Drain {
					continue // evaluated again on the next tick, change or connect
				}
				if req.Speaker.Drain = req.Speaker.Drain || withdraw; !req.Speaker.Drain {
					told.why = bgpAnnounce
					if drain.drains.Drained(cn) {
						told.kept, told.partly = keep, len(keep) < len(vipList)
						req.Vips = keep
					}
				}
			}
			fp := bgpSpeakerFingerprint(req)
			if last, ok := pushed[cn]; ok && last == fp {
				drain.drains.setBgp(cn, told) // the same push, but the maintenance may be new
				continue
			}
			drain.drains.setBgp(cn, bgpTold{why: bgpNotTold})
			c := pb.NewDataplaneServiceClient(rpc.NewTrsfStreamSource(p.Streams(), logger))
			pctx, cancel := context.WithTimeout(ctx, bgpSpeakerPushTimeout)
			_, err := c.SetBgpSpeaker(pctx, req)
			cancel()
			if req.Speaker == nil && isUnimplemented(err) {
				// An agent older than this control plane, and nothing to run on
				// it: not an error (it runs no speaker either way).
				err = nil
			}
			err = startableIfOlder(err)
			status.Record("bgp_speaker", cn, gen, time.Now(), err)
			if err != nil {
				delete(pushed, cn) // retried on the next tick
				logger.Error("reconcile bgp_speaker: SetBgpSpeaker failed", "node", cn, "error", err)
				continue
			}
			pushed[cn] = fp
			drain.drains.setBgp(cn, told)
			if req.Speaker != nil {
				logger.Info("reconcile bgp_speaker: pushed", "node", cn, "peer", req.Speaker.Peer, "med", req.Speaker.Med, "drain", req.Speaker.Drain, "vips", len(req.Vips), "vips_withdrawn_for_drain", len(vipList)-len(req.Vips))
			}
		}
	}

	store.OnChange(reconcile)
	drain.drains.OnChange(reconcile)
	// A VIP apply / delete must not wait for these pushes (the UpdateVip loop
	// pushes asynchronously too); a bgp_speaker apply does, so ConfirmPush sees
	// its result.
	vips.OnChange(func() { safe.Go(logger, "bgp_speaker-vips", reconcile) })
	broker.OnConnect(func(dpType string, p *peer.Peer) {
		if dpType != "l4lb" {
			return
		}
		mu.Lock()
		delete(pushed, p.CommonName()) // a reconnected l4lb may have restarted: push again
		drain.drains.setBgp(p.CommonName(), bgpTold{why: bgpNotTold})
		mu.Unlock()
		reconcile()
	})
	safe.Go(logger, "bgp_speaker", func() {
		t := time.NewTicker(tick)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				reconcile()
			}
		}
	})
}

// bgpSpeakerPushTimeout bounds one push, so a stuck l4lb cannot hold the loop.
const bgpSpeakerPushTimeout = 15 * time.Second

// bgpSpeakerRequest is the push for one node: the most specific entry by
// specificity (0 = no match), and the VIPs. Entries of equal specificity for
// one node ("s1" and "l4lb/s1") are broken by the smaller selector, so the
// choice does not depend on the store's order.
func bgpSpeakerRequest(items []*pbaccess.ResourceBgpSpeakerActionGetResponseDTO, vips []string, specificity func(selector string) int) *pb.DataplaneServiceSetBgpSpeakerRequest {
	items = slices.Clone(items)
	slices.SortFunc(items, func(a, b *pbaccess.ResourceBgpSpeakerActionGetResponseDTO) int {
		return strings.Compare(a.Node, b.Node)
	})
	var best *pbaccess.ResourceBgpSpeakerActionGetResponseDTO
	bestSpec := 0
	for _, it := range items {
		if s := specificity(it.Node); s > bestSpec {
			best, bestSpec = it, s
		}
	}
	req := &pb.DataplaneServiceSetBgpSpeakerRequest{Vips: vips}
	if best != nil {
		req.Speaker = &pb.BgpSpeaker{Peer: best.Peer, LocalAs: best.LocalAs, PeerAs: best.PeerAs,
			HoldTime: best.HoldTime, Med: best.Med, Drain: best.Drain,
			BfdInterval: best.BfdInterval, BfdDetectMult: best.BfdDetectMult,
			GtsmHops: best.GtsmHops, TcpAuth: best.TcpAuth}
		if best.TcpAuth != "" { // a key left from when it was on is not sent
			req.Speaker.TcpAuthKey = best.TcpAuthKey
		}
	}
	return req
}

// bgpSpeakerFingerprint tells two requests apart. It holds the TCP key: keep it out of
// logs.
func bgpSpeakerFingerprint(req *pb.DataplaneServiceSetBgpSpeakerRequest) string {
	var b strings.Builder
	if s := req.Speaker; s != nil {
		fmt.Fprintf(&b, "%s/%d/%d/%d/%d/%v/%d/%d/%d/%q/%q", s.Peer, s.LocalAs, s.PeerAs, s.HoldTime, s.Med, s.Drain, s.BfdInterval, s.BfdDetectMult,
			s.GtsmHops, s.TcpAuth, s.TcpAuthKey)
	}
	b.WriteString("|")
	b.WriteString(strings.Join(req.Vips, ","))
	return b.String()
}

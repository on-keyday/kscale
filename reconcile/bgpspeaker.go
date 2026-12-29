package reconcile

import (
	"context"
	"errors"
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
// "bgp_speaker" status, which apply returns (ConfirmPush), and so is a node that went
// away before it confirmed one (RecordMissed). An l4lb whose agent predates
// SetBgpSpeaker starts all the same (startableError): it announces nothing itself, and
// serves what reaches it by another way. Pushes to one node run one
// at a time (pushQueue), those to different nodes side by side: one that does not
// answer holds up no other, nor another's connect.
func BgpSpeakers(ctx context.Context, store BgpSpeakerDesired, vips BgpVipSource, drains *NodeDrains, broker *dpbroker.Broker, status *Status, startupGrace time.Duration, logger *slog.Logger, tick time.Duration) {
	bgpSpeakersLoop(ctx, store, vips, newBgpDrain(drains, startupGrace, time.Now), broker, status, logger, tick)
}

func bgpSpeakersLoop(ctx context.Context, store BgpSpeakerDesired, vips BgpVipSource, drain *bgpDrain, broker *dpbroker.Broker, status *Status, logger *slog.Logger, tick time.Duration) {
	var mu sync.Mutex                 // of pushed, running, reached and drain; not held during a push
	pushed := map[*peer.Peer]string{} // fingerprint of the last successful push
	running := map[*peer.Peer]bool{}  // a tick must not queue a second push behind one of these
	reached := map[string]uint64{}    // CommonName -> the store generation the node confirmed, on any connection, or is not to get yet

	// next is the request p is to get now and what it tells p. With wait that is not
	// known yet. Caller holds mu.
	next := func(p *peer.Peer, l4lbs []string) (req *pb.DataplaneServiceSetBgpSpeakerRequest, told bgpTold, vipCount int, wait bool) {
		var vipList []string
		for _, v := range vips.Desired() {
			vipList = append(vipList, v.Vip)
		}
		cn := p.CommonName()
		req = bgpSpeakerRequest(store.Desired(), vipList, func(sel string) int { return broker.MatchSpecificity(sel, "l4lb", p) })
		if req.Speaker != nil {
			withdraw, keep, wait := drain.decide(cn, l4lbs, vipList)
			if wait && !req.Speaker.Drain {
				return nil, bgpTold{}, 0, true
			}
			if req.Speaker.Drain = req.Speaker.Drain || withdraw; !req.Speaker.Drain {
				told.why = bgpAnnounce
				if drain.drains.Drained(cn) {
					told.kept, told.partly = keep, len(keep) < len(vipList)
					req.Vips = keep
				}
			}
		}
		return req, told, len(vipList), false
	}

	q := newPushQueue("bgp_speaker", status, store.Generation, func(_ string, p *peer.Peer) {
		cn := p.CommonName()
		mu.Lock()
		defer mu.Unlock()
		peers := broker.List("l4lb")
		if !slices.Contains(peers, p) {
			return // gone, or the node has a new connection: what is recorded by its name is about that one
		}
		var l4lbs []string
		for _, o := range peers {
			l4lbs = append(l4lbs, o.CommonName())
		}
		gen := store.Generation() // before Desired(): the push includes every change up to gen
		req, told, vipCount, wait := next(p, l4lbs)
		if wait {
			reached[cn] = max(reached[cn], gen)
			return // evaluated again on the next tick or change
		}
		fp := bgpSpeakerFingerprint(req)
		if last, ok := pushed[p]; ok && last == fp {
			reached[cn] = max(reached[cn], gen)
			drain.drains.setBgp(cn, told) // the same push, but the maintenance may be new
			return
		}
		drain.drains.setBgp(cn, bgpTold{why: bgpNotTold})
		running[p] = true
		defer delete(running, p)
		err := func() error {
			mu.Unlock()
			defer mu.Lock()
			pctx, cancel := context.WithTimeout(ctx, bgpSpeakerPushTimeout)
			defer cancel()
			_, err := pb.NewDataplaneServiceClient(rpc.NewTrsfStreamSource(p.Streams(), logger)).SetBgpSpeaker(pctx, req)
			return err
		}()
		if req.Speaker == nil && isUnimplemented(err) {
			// An agent older than this control plane, and nothing to run on
			// it: not an error (it runs no speaker either way).
			err = nil
		}
		err = startableIfOlder(err)
		if err != nil {
			delete(pushed, p) // retried on the next tick
			logger.Error("reconcile bgp_speaker: SetBgpSpeaker failed", "node", cn, "error", err)
		}
		if err == nil {
			reached[cn] = max(reached[cn], gen)
		}
		if !slices.Contains(broker.List("l4lb"), p) {
			return // as above: a late outcome must not replace the new connection's (pushAll sees to a node that is gone)
		}
		status.Record("bgp_speaker", cn, gen, time.Now(), err)
		if err != nil {
			return
		}
		pushed[p] = fp
		drain.drains.setBgp(cn, told)
		if req.Speaker != nil {
			logger.Info("reconcile bgp_speaker: pushed", "node", cn, "peer", req.Speaker.Peer, "med", req.Speaker.Med, "drain", req.Speaker.Drain, "vips", len(req.Vips), "vips_withdrawn_for_drain", vipCount-len(req.Vips))
		}
	})

	// pushAll converges the l4lbs that are connected now and returns when each push has
	// ended, also on a connection that replaced one meanwhile: an apply answers with the
	// outcomes. It follows a node over bgpSpeakerPushConns connections and no further: one
	// that reconnects during every push (its agent dies of it) would keep the apply, or a
	// node drain, forever. An l4lb that connects later has a push of its own, of the state
	// as it is by then.
	pushAll := func() {
		gen := store.Generation()
		last := broker.List("l4lb") // per node, the connection last pushed on
		var wg sync.WaitGroup
		for i := range last {
			wg.Add(1)
			safe.Go(logger, "bgp_speaker-push", func() {
				defer wg.Done()
				for n := 1; ; n++ {
					q.Push("l4lb", last[i])
					peers := broker.List("l4lb")
					now := slices.IndexFunc(peers, func(p *peer.Peer) bool { return p.CommonName() == last[i].CommonName() })
					if now < 0 || peers[now] == last[i] || n == bgpSpeakerPushConns {
						return
					}
					last[i] = peers[now]
				}
			})
		}
		wg.Wait()
		// For the apply, also where the failure is recorded: that goes with the node's status
		// when its connection does, which may be before the apply reads it.
		mu.Lock()
		defer mu.Unlock()
		for _, p := range last {
			if cn := p.CommonName(); reached[cn] < gen {
				status.RecordMissed("bgp_speaker", cn, gen, errBgpNodeGone)
			}
		}
	}
	store.OnChange(pushAll)
	drain.drains.OnChange(pushAll)
	// A VIP apply / delete must not wait for these pushes (the UpdateVip loop
	// pushes asynchronously too); a bgp_speaker apply does, so ConfirmPush sees
	// its result.
	vips.OnChange(func() { safe.Go(logger, "bgp_speaker-vips", pushAll) })
	broker.OnConnect(func(dpType string, p *peer.Peer) {
		if dpType != "l4lb" {
			return
		}
		mu.Lock()
		if slices.Contains(broker.List("l4lb"), p) {
			drain.drains.setBgp(p.CommonName(), bgpTold{why: bgpNotTold}) // it may have restarted
		}
		mu.Unlock()
		q.Push(dpType, p) // the others do not depend on it before it has reported: the tick sees to them
	})
	tickPass := func() {
		peers := broker.List("l4lb")
		mu.Lock()
		for p := range pushed {
			if !slices.Contains(peers, p) {
				delete(pushed, p)
			}
		}
		peers = slices.DeleteFunc(slices.Clone(peers), func(p *peer.Peer) bool { return running[p] })
		mu.Unlock()
		for _, p := range peers {
			safe.Go(logger, "bgp_speaker-push", func() { q.Push("l4lb", p) })
		}
	}
	safe.Go(logger, "bgp_speaker", func() {
		t := time.NewTicker(tick)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				tickPass()
			}
		}
	})
}

// bgpSpeakerPushTimeout bounds one push, so a stuck l4lb cannot hold up an apply
// for long.
const bgpSpeakerPushTimeout = 15 * time.Second

// bgpSpeakerPushConns is on how many connections of one node an apply pushes: the one it
// finds and one that replaces it.
const bgpSpeakerPushConns = 2

var errBgpNodeGone = errors.New("the connection was lost before the node confirmed the push; it is pushed again when the node connects")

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

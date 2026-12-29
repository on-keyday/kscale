package reconcile

import (
	"context"
	"log/slog"
	"net/netip"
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

// DnsVipsResource is the reconcile.Status key the dns VIP loop records under.
const DnsVipsResource = "dns_vips"

// dnsVipsPushTimeout bounds one push. The agent writes to its DNS provider before it
// answers, within a limit of its own that is shorter.
const dnsVipsPushTimeout = 30 * time.Second

// DnsVipSource is the vip store as the dns VIP loop reads it (vip.Assigned).
type DnsVipSource interface {
	// Sets returns, of one moment, the VIPs to publish and those to withdraw: known to
	// have been deleted, or on standby.
	Sets() (desired []*pbaccess.ResourceVipActionGetResponseDTO, deleted []string)
	OnChange(func())
	Generation() uint64
}

// DnsVips pushes every dns node the desired VIPs, and those to withdraw
// (DnsControlService.SetVips). UpdateVip, which the dns nodes get too, only adds:
// from this push a node learns that a VIP was deleted and withdraws its A record.
//
// It pushes on a change of the VIPs, inside the apply, so that apply returns a provider's
// refusal (ConfirmPush); on dns (re)connect, in the background, as a
// slow provider must not hold up the node's other pushes; and on a tick, to every
// node, changed or not: the answer says whether the zone is up to date now, which an
// agent that started, or got another token or domain, after the last push may have
// failed at. To an agent that is up to date the push costs nothing. An agent
// that predates SetVips keeps working from UpdateVip as it did: logged, not an
// error, which would keep node_run from starting it.
//
// Of the VIPs that are not desired, only one that the source names is withdrawn; its mere absence is no reason: a
// control plane that lost its state, or holds an entry that is not an address, must
// not take the public name down. The cost: a VIP deleted before such a loss keeps its
// record if the dns node had not taken the push by then. The node goes on reporting it,
// so drift (WatchDrift) shows it; applying and deleting it again withdraws it.
func DnsVips(ctx context.Context, vips DnsVipSource, broker *dpbroker.Broker, status *Status, logger *slog.Logger, tick time.Duration) {
	var mu sync.Mutex // one round at a time
	var pushedMu sync.Mutex
	pushed := map[string]string{} // dns CN -> the last request it took
	var lastInvalid string

	push := func(p *peer.Peer, req *pb.DnsControlServiceSetVipsRequest, fp string, gen uint64, again bool) {
		cn := p.CommonName()
		pushedMu.Lock()
		last, ok := pushed[cn]
		pushedMu.Unlock()
		same := ok && last == fp
		if same && !again {
			return
		}
		c := pb.NewDnsControlServiceClient(rpc.NewTrsfStreamSource(p.Streams(), logger))
		pctx, cancel := context.WithTimeout(ctx, dnsVipsPushTimeout)
		_, err := c.SetVips(pctx, req)
		cancel()
		if err != nil && isUnimplemented(err) {
			if same {
				return // said before
			}
			logger.Warn("reconcile dns_vips: the dns agent predates SetVips; it publishes one VIP, and only when it starts", "node", cn)
			err = nil
		}
		status.Record(DnsVipsResource, cn, gen, time.Now(), err)
		pushedMu.Lock()
		defer pushedMu.Unlock()
		if err != nil {
			delete(pushed, cn) // retried on the next tick
			logger.Error("reconcile dns_vips: SetVips failed", "node", cn, "vips", req.Vips, "withdrawn", req.Withdrawn, "error", err)
			return
		}
		pushed[cn] = fp
		if same {
			return
		}
		logger.Info("reconcile dns_vips: pushed", "node", cn, "vips", req.Vips, "withdrawn", req.Withdrawn)
	}

	reconcile := func(again bool) {
		mu.Lock()
		defer mu.Unlock()
		gen := vips.Generation() // before the lists: the request includes every change up to gen
		var invalid []string     // left out, or the agent would refuse the whole request
		addrs := func(in []string) (out []string) {
			for _, v := range in {
				if _, err := netip.ParseAddr(v); err != nil {
					invalid = append(invalid, v)
					continue
				}
				out = append(out, v)
			}
			return out
		}
		desired, deleted := vips.Sets()
		var publish []string
		for _, v := range desired {
			publish = append(publish, v.Vip)
		}
		req := &pb.DnsControlServiceSetVipsRequest{Withdrawn: addrs(deleted), Vips: addrs(publish)}
		if p := strings.Join(invalid, ","); p != lastInvalid {
			lastInvalid = p
			if p != "" {
				logger.Warn("reconcile dns_vips: VIPs that are not addresses are left out", "vips", invalid)
			}
		}
		fp := strings.Join(req.Vips, ",") + "|" + strings.Join(req.Withdrawn, ",")
		var wg sync.WaitGroup // together: one node that hangs must not hold up the others
		for _, p := range broker.List("dns") {
			wg.Add(1)
			safe.Go(logger, "dns_vips-push", func() {
				defer wg.Done()
				push(p, req, fp, gen, again)
			})
		}
		wg.Wait()
	}

	vips.OnChange(func() { reconcile(false) })
	broker.OnConnect(func(dpType string, p *peer.Peer) {
		if dpType != "dns" {
			return
		}
		safe.Go(logger, "dns_vips-connect", func() {
			mu.Lock() // not in the middle of a round, which would put it back
			pushedMu.Lock()
			delete(pushed, p.CommonName()) // a reconnected agent may have restarted: push again
			pushedMu.Unlock()
			mu.Unlock()
			reconcile(false)
		})
	})
	safe.Go(logger, DnsVipsResource, func() {
		t := time.NewTicker(tick)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				reconcile(true)
			}
		}
	})
}

package reconcile

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/internal/safe"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/rpc"
	"github.com/on-keyday/kscale/service/openport"
)

// PortFilterResource is the reconcile.Status key the port filter loop records
// under.
const PortFilterResource = "port_filter"

// PortFilterVips is the vip store as the port filter loop reads it (the
// port_filter switch of each VIP).
type PortFilterVips interface {
	Desired() []*pbaccess.ResourceVipActionGetResponseDTO
	OnChange(func())
	Generation() uint64
}

// PortFilter pushes every l4lb node its FULL port filter
// (DataplaneService.SetPortFilter, B7): for each VIP whose vip resource has
// port_filter on, the TCP/UDP ports the router ACL declarations open (acls: the
// open_port loop's own input, open_port with the net_services merged in). The
// l4lb then drops VIP-destined TCP/UDP to any other port that has no route; a
// routed port (l4_route, net_service) is allowed by its route. A VIP with
// port_filter off is left out, which the l4lb reads as "not filtered".
//
// It pushes on a change of either input, on l4lb (re)connect, and retries a
// failed push on a tick; a node gets a push only when its set changed. Push
// failures are recorded as the l4lb's "port_filter" status (vip apply returns
// them). An l4lb agent that predates SetPortFilter answers Unimplemented: that
// is recorded as an error while some VIP is filtered (the node forwards every
// port), and as success while none is (it already does what was asked). Unlike
// l4_route's unresolved members, such an error is meant to reach node_run's
// start gate: an l4lb that would forward the ports the operator closed is not
// started on its own (node start force=true overrides, as for any error). The
// whole loop runs under one lock, so its pushes never overlap.
func PortFilter(ctx context.Context, vips PortFilterVips, acls OpenPortDesired, broker *dpbroker.Broker, status *Status, logger *slog.Logger, tick time.Duration) {
	portFilterLoop(ctx, vips, acls, broker, status, logger, tick, l4routePushTimeout)
}

// portFilterLoop is PortFilter with the bound of one push.
func portFilterLoop(ctx context.Context, vips PortFilterVips, acls OpenPortDesired, broker *dpbroker.Broker, status *Status, logger *slog.Logger, tick, pushTimeout time.Duration) {
	var mu sync.Mutex
	pushed := map[string]string{} // l4lb CN -> fingerprint of the last successful push
	var lastProblems string

	reconcile := func() {
		mu.Lock()
		defer mu.Unlock()
		gen := max(vips.Generation(), acls.Generation()) // before Desired(): the set sent includes every change up to gen
		req, problems := PortFilterRequest(vips.Desired(), acls.Desired())
		if p := strings.Join(problems, "; "); p != lastProblems {
			lastProblems = p
			if p != "" {
				logger.Warn("reconcile port_filter: declarations left out of the filter", "problems", problems)
			}
		}
		fp := portFilterFingerprint(req)
		for _, p := range broker.List("l4lb") {
			cn := p.CommonName()
			if last, ok := pushed[cn]; ok && last == fp {
				continue
			}
			c := pb.NewDataplaneServiceClient(rpc.NewTrsfStreamSource(p.Streams(), logger))
			// Bounded: an apply of open_port, net_service or connector waits for this with
			// the lock those of l4_route and vip need too.
			pctx, cancel := context.WithTimeout(ctx, pushTimeout)
			_, err := c.SetPortFilter(pctx, req)
			cancel()
			if err != nil && len(req.Vips) == 0 && isUnimplemented(err) {
				err = nil // an agent without the filter: nothing is filtered, as asked
			}
			status.Record(PortFilterResource, cn, gen, time.Now(), err)
			if err != nil {
				delete(pushed, cn) // retried on the next tick
				logger.Error("reconcile port_filter: SetPortFilter failed", "node", cn, "vips", len(req.Vips), "error", err)
				continue
			}
			pushed[cn] = fp
			logger.Info("reconcile port_filter: pushed port filter", "node", cn, "filter", fp)
		}
	}

	vips.OnChange(reconcile)
	acls.OnChange(reconcile)
	broker.OnConnect(func(dpType string, p *peer.Peer) {
		if dpType != "l4lb" {
			return
		}
		mu.Lock()
		delete(pushed, p.CommonName()) // a reconnected l4lb may have restarted: push again
		mu.Unlock()
		reconcile()
	})

	safe.Go(logger, PortFilterResource, func() {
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

// PortFilterRequest derives the push from the vip resources and the router
// ACL declarations: one entry per VIP with port_filter on, listing every TCP/UDP
// port of every ACL. An ACL port limited to one source ("tcp:8539@203.0.113.5")
// is allowed on an IPv4 VIP only: the router enforces the source for IPv4 (the
// l4lb does not look at sources), while an IPv6 client can never be that IPv4
// host, so opening the port on the IPv6 VIP would widen the declaration. ICMP
// entries are not ports (vip.icmp_echo governs the l4lb's echo). problems lists
// what was left out: a VIP that is not an address, an ACL whose ports do not
// parse (left out whole, as the open_port loop does).
func PortFilterRequest(vips []*pbaccess.ResourceVipActionGetResponseDTO, acls []*pbaccess.ResourceOpenPortActionGetResponseDTO) (*pb.DataplaneServiceSetPortFilterRequest, []string) {
	var problems []string
	type pp struct {
		proto string
		port  uint32
	}
	anySource := map[pp]bool{}
	oneSource := map[pp]bool{}
	for _, a := range acls {
		ports, err := openport.ParsePorts(a.Ports)
		if err != nil {
			problems = append(problems, fmt.Sprintf("acl %s: %v", a.AclName, err))
			continue
		}
		for _, p := range ports {
			if p.Protocol != "tcp" && p.Protocol != "udp" {
				continue
			}
			k := pp{p.Protocol, uint32(p.Port)}
			if p.Source == "" {
				anySource[k] = true
			} else {
				oneSource[k] = true
			}
		}
	}
	list := func(v4 bool) []*pb.PortFilterPort {
		set := map[pp]bool{}
		for k := range anySource {
			set[k] = true
		}
		if v4 {
			for k := range oneSource {
				set[k] = true
			}
		}
		out := make([]*pb.PortFilterPort, 0, len(set))
		for k := range set {
			out = append(out, &pb.PortFilterPort{Proto: k.proto, Port: k.port})
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].Proto != out[j].Proto {
				return out[i].Proto < out[j].Proto
			}
			return out[i].Port < out[j].Port
		})
		return out
	}
	req := &pb.DataplaneServiceSetPortFilterRequest{}
	seen := map[netip.Addr]bool{}
	for _, v := range vips {
		if !v.PortFilter {
			continue
		}
		addr, err := netip.ParseAddr(v.Vip)
		if err != nil {
			problems = append(problems, fmt.Sprintf("vip %q: %v", v.Vip, err))
			continue
		}
		addr = addr.Unmap()
		if seen[addr] { // "::ffff:192.0.2.10" and "192.0.2.10" are one VIP
			continue
		}
		seen[addr] = true
		req.Vips = append(req.Vips, &pb.PortFilterVip{Vip: addr.String(), Ports: list(addr.Is4())})
	}
	sort.Slice(req.Vips, func(i, j int) bool { return req.Vips[i].Vip < req.Vips[j].Vip })
	return req, problems
}

func portFilterFingerprint(req *pb.DataplaneServiceSetPortFilterRequest) string {
	var b strings.Builder
	for _, v := range req.Vips {
		fmt.Fprintf(&b, "%s[", v.Vip)
		for _, p := range v.Ports {
			fmt.Fprintf(&b, "%s:%d,", p.Proto, p.Port)
		}
		b.WriteString("];")
	}
	return b.String()
}

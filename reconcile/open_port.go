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
	"github.com/on-keyday/kscale/service/openport"
)

// OpenPortDesired is the desired-state source the OpenPort controller reconciles
// (satisfied by the generated open_port store; schema.reconcile.custom keeps the loop
// hand-written here rather than generated).
type OpenPortDesired interface {
	Desired() []*pbaccess.ResourceOpenPortActionGetResponseDTO
	OnChange(func())
	Generation() uint64
}

const (
	openPortTick = 5 * time.Second
	// A failed push is tried again after openPortRetryMin, then after twice as long each
	// time, up to openPortRetryMax: every try logs in to the router. The first ones come
	// well before the reload by which the router takes back a change that was cut off: if
	// the change is there in full, the agent then calls the reload off. It does not make a
	// change a second time that was cut off (router/dev.SyncACL): one that cuts the
	// connection to the router would reload it at every try.
	openPortRetryMin = 10 * time.Second
	openPortRetryMax = 5 * time.Minute
	// openPortPushTimeout bounds one ACL's push. The agent saves the router's
	// configuration twice in it, which takes a router many seconds.
	openPortPushTimeout = 2 * time.Minute
	// openPortLateMax is after how many pushes that ran into that timeout, since the last
	// good one or change, no more are tried until the next change. An agent that repeats a cut-off
	// change (cutOffByOldAgent) may not get to say so in time.
	openPortLateMax = 2
)

// OpenPort wires the open_port reconcile loop: push every desired ACL's ports to every
// router node via RouterService.DesireOpenPort (which SyncACLs the device), on desired
// change and on node connect. Hand-written (not generated) because the resource's
// []string "proto:port" ports must be parsed into the southbound []*PortInfo — a
// conversion the generated field-copy emitter can't express. Like the other reconcilers
// this is additive: an ACL dropped from desired is no longer pushed, but not removed
// from the device (RouterService has no whole-ACL delete). Pushes to one node run one
// at a time (pushQueue).
//
// On a tick it retries a push that failed (openPortRetryMin), so that a port does not
// stay open, or closed, until the next change; and it pushes a set that changed without
// OnChange: the ports of containers follow the known workload nodes.
//
// For startupGrace after the loop starts, the ACLs in unplaced (nil: none) are left on
// the routers as they are: the node that is not known may only be reconnecting, and
// closing its port to open it again would cut a working service at every start of the
// control plane. They are recorded as withheld (Status.SetWithheld), for the applies
// whose change waits.
func OpenPort(ctx context.Context, store OpenPortDesired, unplaced func() []string, broker *dpbroker.Broker, status *Status, startupGrace time.Duration, logger *slog.Logger) {
	openPortLoop(ctx, store, unplaced, broker, status, startupGrace, func(ctx context.Context, p *peer.Peer, req *pb.RouterServiceDesireOpenPortRequest) error {
		_, err := pb.NewRouterServiceClient(rpc.NewTrsfStreamSource(p.Streams(), logger)).DesireOpenPort(ctx, req)
		return err
	}, logger)
}

// openPortSent is the last push on one router connection.
type openPortSent struct {
	set      string // the set it sent (openPortSet)
	failures int    // pushes that failed since the last good one
	retryAt  time.Time
	late     int  // of those, the ones that ran into openPortPushTimeout
	stop     bool // not to be tried again (cutOffByOldAgent, openPortLateMax)
}

// cutOffByOldAgent reports whether err is that of a router agent that does make a change
// a second time, after it began one. Such a push is not retried: it is left to the next
// change, as it was before there were retries.
func cutOffByOldAgent(err error) bool {
	return slices.ContainsFunc([]string{
		"router will reload in 5 min", "failed to set safety reload timer", "failed to cancel reload or save",
	}, func(s string) bool { return strings.Contains(err.Error(), s) })
}

func openPortLoop(ctx context.Context, store OpenPortDesired, unplaced func() []string, broker *dpbroker.Broker, status *Status, startupGrace time.Duration,
	push func(context.Context, *peer.Peer, *pb.RouterServiceDesireOpenPortRequest) error, logger *slog.Logger) {
	holdUntil := time.Now().Add(startupGrace)
	// next is the ACLs to push now, and the names of those left alone.
	next := func() (acls []*pbaccess.ResourceOpenPortActionGetResponseDTO, held []string) {
		if unplaced != nil && time.Now().Before(holdUntil) {
			held = unplaced()
		}
		for _, a := range store.Desired() {
			if !slices.Contains(held, a.AclName) {
				acls = append(acls, a)
			}
		}
		return acls, held
	}
	var mu sync.Mutex
	sent := map[*peer.Peer]openPortSent{}
	running := map[*peer.Peer]bool{} // a tick must not queue a second push behind one of these

	q := newPushQueue("open_port", status, store.Generation, func(_ string, p *peer.Peer) {
		mu.Lock()
		running[p] = true
		mu.Unlock()
		defer func() {
			mu.Lock()
			delete(running, p)
			mu.Unlock()
		}()
		gen := store.Generation() // read before Desired(): the set sent includes every change up to gen
		acls, held := next()
		var pushErr error
		failed := false // for a reason another try can mend
		stop, late := false, false
		for _, item := range acls {
			ports, err := openport.ParsePorts(item.Ports)
			if err != nil {
				logger.Error("reconcile open_port: bad ports", "acl", item.AclName, "error", err)
				pushErr = err
				continue
			}
			pctx, cancel := context.WithTimeout(ctx, openPortPushTimeout)
			err = push(pctx, p, &pb.RouterServiceDesireOpenPortRequest{AclName: item.AclName, Ports: ports})
			late = pctx.Err() != nil
			cancel()
			if err != nil {
				logger.Error("reconcile open_port: DesireOpenPort failed", "node", p.CommonName(), "acl", item.AclName, "error", err)
				pushErr, failed = err, true
			}
			if err != nil && cutOffByOldAgent(err) {
				stop = true
				break // the next ACL's push would save what this one left
			}
			if err != nil && late {
				break // the router does not answer: do not wait as long for each ACL
			}
		}
		mu.Lock()
		was := sent[p]
		now := openPortSent{set: openPortSet(acls)}
		if failed {
			now.failures = was.failures + 1
			if was.set == now.set {
				now.late = was.late
			}
			if late {
				now.late++
			}
			now.stop = stop || now.late >= openPortLateMax
			if now.stop {
				logger.Error("reconcile open_port: a change may have cut the router off; none of its ACLs is pushed again until one changes or its agent reconnects", "node", p.CommonName())
			}
			now.retryAt = time.Now().Add(openPortBackoff(now.failures))
		}
		sent[p] = now
		mu.Unlock()
		withheld := map[string]string{}
		for _, acl := range held {
			withheld[acl] = "the control plane just started, and no node of a container that opens ports in this ACL is known yet: the router keeps what it has, until " + holdUntil.Format(time.RFC3339) + " at the latest"
		}
		if len(held) > 0 {
			logger.Info("reconcile open_port: no node of a container is known yet; leaving its ACL on the router as it is", "node", p.CommonName(), "acls", held, "until", holdUntil)
		}
		status.SetWithheld("open_port", p.CommonName(), gen, withheld)
		status.Record("open_port", p.CommonName(), gen, time.Now(), pushErr)
	})
	store.OnChange(func() {
		for _, p := range broker.List("router") {
			q.Push("router", p)
		}
	})
	broker.OnConnect(func(dpType string, p *peer.Peer) {
		if dpbroker.Matches("router", dpType) {
			q.Push(dpType, p) // converge the new node to current desired state
		}
	})

	tick := func() {
		routers := broker.List("router")
		acls, _ := next()
		set := openPortSet(acls)
		var due []*peer.Peer
		mu.Lock()
		for p := range sent {
			if !slices.Contains(routers, p) {
				delete(sent, p)
			}
		}
		for _, p := range routers {
			last, ok := sent[p]
			switch {
			case !ok || running[p]: // !ok: its push on connect has not finished
			case last.set != set || last.failures > 0 && !last.stop && !time.Now().Before(last.retryAt):
				due = append(due, p)
			}
		}
		mu.Unlock()
		for _, p := range due { // each on its own: one that does not answer holds up no other
			safe.Go(logger, "open_port", func() { q.Push("router", p) })
		}
	}
	safe.Go(logger, "open_port", func() {
		t := time.NewTicker(openPortTick)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				tick()
			}
		}
	})
}

// openPortBackoff is the wait after the n-th failure in a row (n >= 1).
func openPortBackoff(n int) time.Duration {
	d := openPortRetryMin
	for ; n > 1 && d < openPortRetryMax; n-- {
		d *= 2
	}
	return min(d, openPortRetryMax)
}

// openPortSet identifies a set of ACLs, whatever order the store lists them in.
func openPortSet(acls []*pbaccess.ResourceOpenPortActionGetResponseDTO) string {
	out := make([]string, 0, len(acls))
	for _, a := range acls {
		out = append(out, fmt.Sprintf("%s%q", a.AclName, a.Ports))
	}
	slices.Sort(out)
	return strings.Join(out, ";")
}

package reconcile

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/on-keyday/kscale/consts"
	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/internal/safe"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
	wkt "github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/rpc"
	"github.com/on-keyday/kscale/service/l4route"
)

// L4RouteDesired is the desired-state source the L4Route controller reconciles
// (satisfied by the generated l4_route store).
type L4RouteDesired interface {
	Desired() []*pbaccess.ResourceL4RouteActionGetResponseDTO
	OnChange(func())
	Generation() uint64
}

// L4Route pushes every l4lb node its FULL port-route set
// (DataplaneService.SetPortRoutes): one PortRoute per resolved member of each
// route, so a route with several members arrives as several PortRoutes with the
// same (proto, port) — a pool the l4lb spreads per flow. A member's destination
// is its node's reported interface address, so the set is recomputed on a tick
// as well as on a declaration change and on l4lb (re)connect; a node only gets a
// push when its set actually changed. A member whose node does not resolve (not
// connected, no bound interface yet) is left out and the others carry the port,
// but one whose datapath runs without its agent stays for memberHold first, and
// one that was left out settles before it is back (member_flap.go);
// a route with no member left is left out — the port falls back to the
// consistent hash. That is NOT recorded as the l4lb's error: the status feeds
// node_run's start gate, and a workload node being down must not keep the l4lb
// from starting. `l4-route apply` and `l4-route diff` report unresolved members
// instead; the status carries only SetPortRoutes push failures. A member whose
// container for the port is not up is left out too while another member can
// carry the port (ready, see PortReadiness and l4route.Resolve), and so is one
// whose node is in maintenance (NodeDrains). The whole loop
// runs under one lock, so its pushes never overlap (a slow l4lb holds up the
// others; the set is small). The source policies (allow_sources, deny_sources) go in
// the same push as the routes (pushPortRoutes).
//
// It returns the gate that keeps node_run from starting an l4lb before it was sent the
// source policies.
//
// Startup hold. Right after the control plane starts it knows no node: every
// member is unresolved until its node has reconnected and sent its first stats,
// while the l4lb still routes from its checkpoint. Pushing what resolves at that
// moment replaced working routes with a partial set and sent those ports to the
// consistent hash until the members came back. So for startupGrace after the loop
// starts, a set with a member left out is not pushed and the l4lb keeps what it
// has. A member whose container state has not been read yet counts as left out
// here (the checkpoint may already leave it out); one known to be down does not,
// nor does an absent node in maintenance while another member is up.
// The hold ends for good at the first set in which every member resolves, or
// when startupGrace has passed; from then on the rule above applies (a member
// still missing is taken as down). The hold is over the whole set, because the
// push replaces the whole set: one member that never resolves (a node gone for
// good but still named in a route) keeps every l4lb at what it has, and any
// declaration change waiting to be pushed, for the full startupGrace after each
// start. The holding log line names the members it waits for.
//
// The hold is for an l4lb that forwards by its checkpoint. One that reports that it does
// not run gets the sets of the hold too, for node_run is about to start it: started
// without one, it would send every routed port to the consistent hash, and those with a
// source policy from every source. Such a set names the ports that miss a member
// (Incomplete) and the machines it waits for, for which the agent keeps the destinations its
// checkpoint has there (it has none with --restore-after 0): a
// stopped l4lb, or one whose agent restarted, then starts with the pools it had and not
// only with what resolves. A node without an expected_node that is in a pool only by its
// container is not known yet, so not waited for: it is back in the pool when it connects.
// Waiting instead would leave an l4lb that booted without any
// VIP for as long as one member is missing. The first set after the hold names none and
// replaces what was kept.
func L4Route(ctx context.Context, store L4RouteDesired, cache l4route.StatSource, ready *PortReadiness, broker *dpbroker.Broker, status *Status, startupGrace time.Duration, logger *slog.Logger) *L4RouteGate {
	push := func(ctx context.Context, p *peer.Peer, req *pb.DataplaneServiceSetFilteredPortRoutesRequest) error {
		c := pb.NewDataplaneServiceClient(rpc.NewTrsfStreamSource(p.Streams(), logger))
		ctx, cancel := context.WithTimeout(ctx, l4routePushTimeout)
		defer cancel()
		return pushPortRoutes(ctx, c, req)
	}
	return l4routeLoop(ctx, store, cache, ready, broker, status, newStartupHold(time.Now(), startupGrace, time.Now), push, 3*time.Second, logger)
}

// L4RouteGate knows which l4lbs were sent a port-route set on their connection.
type L4RouteGate struct {
	store  L4RouteDesired
	broker *dpbroker.Broker

	mu   sync.Mutex
	sent map[string]*peer.Peer // l4lb CN -> the connection of the last successful push
	idle map[string]*peer.Peer // l4lb CN -> the connection on which node_run found it not running
}

func (g *L4RouteGate) set(p *peer.Peer) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.sent[p.CommonName()] = p
}

func (g *L4RouteGate) has(p *peer.Peer) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.sent[p.CommonName()] == p
}

// heldBack reports whether the l4lb at p, which reports batch, is to keep what it has
// while the startup hold lasts: it runs, and ran before this control plane saw it.
func (g *L4RouteGate) heldBack(p *peer.Peer, batch *pbstat.StatBatch) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	cn := p.CommonName()
	return g.sent[cn] != p && g.idle[cn] != p && !reportsNotRunning(batch)
}

// StartBlocked says why the node at p must not be started yet, "" when it may: it is an
// l4lb that has not been sent the source policies on this connection, and would open
// their ports to every source.
//
// node_run asks before every start, forced or not. An l4lb it asks about does not run, so
// it is remembered as one the startup hold does not keep from its sets: started before the
// first push (by force, or because no route has a policy), it gets one on the next tick.
func (g *L4RouteGate) StartBlocked(p *peer.Peer) string {
	if g.has(p) || !slices.Contains(g.broker.List("l4lb"), p) {
		return ""
	}
	g.mu.Lock()
	g.idle[p.CommonName()] = p
	g.mu.Unlock()
	for _, it := range g.store.Desired() {
		if len(it.AllowSources)+len(it.DenySources) > 0 {
			return "l4_route: allow_sources and deny_sources have not been sent to it yet; a forced start opens their ports to every source"
		}
	}
	return ""
}

// portRoutesClient is the part of DataplaneServiceClient a push uses.
type portRoutesClient interface {
	SetPortRoutes(context.Context, *pb.DataplaneServiceSetPortRoutesRequest) (*wkt.Empty, error)
	SetFilteredPortRoutes(context.Context, *pb.DataplaneServiceSetFilteredPortRoutesRequest) (*pb.DataplaneServiceSetFilteredPortRoutesResponse, error)
}

// pushPortRoutes sends the set: by SetPortRoutes while no port has a source policy or is
// incomplete, which every agent knows. An agent that does not know SetFilteredPortRoutes
// keeps nothing for an incomplete port, and gets the routes that resolve. An agent from
// before source policies (it answers SetFilteredPortRoutes Unimplemented) gets the routes without one, and the ports of the
// others closed (closedRoute): with their routes, or with none, they would be open to
// every source. An l4lb whose balancer object predates them closes those ports itself and
// says so in the response; if it only withholds the routes (no Closed), it is sent the
// same as the older agent. Either way the result is a *withheldRoutes. That is not a
// failed push. As an error of the node it would keep
// node_run from starting the l4lb, and with it every other port of the VIP; the apply
// and the diff of the withheld routes report it instead (Status.Withheld).
func pushPortRoutes(ctx context.Context, c portRoutesClient, req *pb.DataplaneServiceSetFilteredPortRoutesRequest) error {
	unfiltered := func() error {
		_, err := c.SetPortRoutes(ctx, &pb.DataplaneServiceSetPortRoutesRequest{Routes: req.Routes})
		return err
	}
	if len(req.Policies) == 0 && len(req.Incomplete) == 0 {
		return unfiltered()
	}
	resp, err := c.SetFilteredPortRoutes(ctx, req)
	oldAgent := isUnimplemented(err)
	if oldAgent && len(req.Policies) == 0 {
		return unfiltered()
	}
	if err != nil && !oldAgent {
		return err
	}
	why := "the l4lb's agent predates allow_sources and deny_sources: the port is closed to every source there"
	if !oldAgent {
		if resp.Withheld == "" {
			return nil
		}
		if resp.Closed {
			why = resp.Withheld
		} else { // its reason says that the port is open, which is mended below
			why = "the l4lb's balancer object predates allow_sources and deny_sources: the port is closed to every source there"
		}
	}
	withheld := &withheldRoutes{ports: map[string]string{}}
	for _, p := range req.Policies {
		withheld.ports[fmt.Sprintf("%s:%d", p.Proto, p.Port)] = why
	}
	if !oldAgent && resp.Closed {
		return withheld // the agent has programmed the others
	}
	open := &pb.DataplaneServiceSetPortRoutesRequest{}
	for _, r := range req.Routes {
		if _, ok := withheld.ports[fmt.Sprintf("%s:%d", r.Proto, r.Port)]; !ok {
			open.Routes = append(open.Routes, r)
		}
	}
	for _, p := range req.Policies {
		open.Routes = append(open.Routes, closedRoute(p.Proto, p.Port))
	}
	if _, err := c.SetPortRoutes(ctx, open); err != nil {
		// %v: the result must not read as Unimplemented, which can count as success.
		return fmt.Errorf("the routes without a source policy: %v", err)
	}
	return withheld
}

// closedRoute closes a port on an l4lb that cannot enforce its source policy. Every
// balancer object that has port routes drops what it would send to 0.0.0.0 (l4lb/c/lb.c,
// at encap), and every agent that has them takes the address.
func closedRoute(proto string, port uint32) *pb.PortRoute {
	return &pb.PortRoute{Proto: proto, Port: port, Dest: &pb.Destination{IpAddr: "0.0.0.0", HardwareAddr: make([]byte, 6)}}
}

// withheldRoutes: the push went through without these ports' routes.
type withheldRoutes struct{ ports map[string]string } // "tcp:8443" -> why

func (w *withheldRoutes) Error() string {
	return "withheld: " + strings.Join(slices.Sorted(maps.Keys(w.ports)), ", ")
}

// l4routePushTimeout bounds one push, so a stuck l4lb cannot hold the loop, nor
// the apply or node drain that runs it.
const l4routePushTimeout = 15 * time.Second

// startupHold decides whether a port-route set with members left out is held back
// (see L4Route). The loop calls it under its lock.
type startupHold struct {
	// resource names the loop in the log lines ("" = l4_route); peer_endpoint
	// holds its pushes by the same rule.
	resource string
	until    time.Time
	now      func() time.Time
	over     bool
	logged   bool
}

func newStartupHold(start time.Time, grace time.Duration, now func() time.Time) *startupHold {
	return &startupHold{until: start.Add(grace), now: now, over: grace <= 0}
}

// hold reports whether a set that leaves out the members in missing must not be
// pushed yet. A complete set, or the end of the grace period, ends the hold.
func (h *startupHold) hold(missing []string, logger *slog.Logger) bool {
	if h.over {
		return false
	}
	name := h.resource
	if name == "" {
		name = "l4_route"
	}
	if len(missing) == 0 {
		h.over = true
		logger.Info("reconcile " + name + ": every member resolves; startup hold over")
		return false
	}
	if !h.now().Before(h.until) {
		h.over = true
		logger.Warn("reconcile "+name+": startup hold over with members unresolved; pushing what resolves", "unresolved", missing)
		return false
	}
	if !h.logged {
		h.logged = true
		logger.Info("reconcile "+name+": holding the push until every member resolves or the startup hold ends", "until", h.until, "unresolved", missing)
	}
	return true
}

func l4routeLoop(ctx context.Context, store L4RouteDesired, cache l4route.StatSource, ready *PortReadiness, broker *dpbroker.Broker, status *Status, startup *startupHold,
	push func(context.Context, *peer.Peer, *pb.DataplaneServiceSetFilteredPortRoutesRequest) error, tick time.Duration, logger *slog.Logger) *L4RouteGate {
	var mu sync.Mutex
	pushed := map[string]string{} // l4lb CN -> fingerprint of the last successful push
	gate := &L4RouteGate{store: store, broker: broker, sent: map[string]*peer.Peer{}, idle: map[string]*peer.Peer{}}
	// l4lb CN -> the objects it reported when it was sent source policies. Another object
	// is loaded without a reconnect, and may have source policies when the one before had
	// none, or the reverse: push again then, to know which ports are closed.
	policedBy := map[string]string{}
	known := map[string]bool{} // the l4lbs of earlier passes (NodeDrains.awayL4lbs)
	drains := ready.drains()
	var drainLogged string

	reconcile := func() {
		mu.Lock()
		defer mu.Unlock()
		req := &pb.DataplaneServiceSetFilteredPortRoutesRequest{}
		var unresolved []string // logged once per change of the set
		var missing []string    // the members among them (not a bad port), and those of unknown readiness
		var notReady []string
		kept := poolDrainNotes{} // nodes in maintenance still in a pool
		drained := drains.set()
		judge := passReadiness{ready, drained}
		gen := store.Generation() // read before Desired(): the set sent includes every change up to gen
		items := store.Desired()
		// (Name, Port): a net_service's routes share one name, one per port, and the
		// fingerprint (which decides whether to push) depends on this order.
		sort.Slice(items, func(i, j int) bool {
			if items[i].Name != items[j].Name {
				return items[i].Name < items[j].Name
			}
			return items[i].Port < items[j].Port
		})
		named := map[string]bool{}
		for _, it := range items {
			for _, sel := range l4route.Members(it.Node, it.Nodes) {
				named[sel] = true
			}
			pol, err := l4routePolicy(it)
			if err != nil { // apply refuses it; never open the port without it
				unresolved = append(unresolved, fmt.Sprintf("%s (%s): %v", it.Name, it.Port, err))
				if proto, port, perr := l4route.ParsePort(it.Port); perr == nil {
					req.Policies = append(req.Policies, &pb.PortSourcePolicy{Proto: proto, Port: uint32(port), Deny: []string{"0.0.0.0/0", "::/0"}})
				}
				continue
			}
			if pol != nil {
				req.Policies = append(req.Policies, pol)
			}
			routes, incomplete := l4routeRequest(it, broker, cache, judge, &unresolved, &missing, &notReady, kept)
			req.Routes = append(req.Routes, routes...)
			if incomplete != nil {
				req.Incomplete = append(req.Incomplete, incomplete)
			}
		}
		ready.forgetMembers(named)
		// During the hold only the l4lbs that forward nothing yet, or already by a set of
		// this control plane, get this one (see L4Route).
		holding := startup.hold(missing, logger)
		if !holding {
			req.Incomplete = nil // a member still missing is down
			ready.setPools(req.Routes)
			kept.log(&drainLogged, logger)
		}
		fp := fingerprint(req)
		var todo []*peer.Peer
		for _, p := range broker.List("l4lb") {
			cn := p.CommonName()
			if holding && gate.heldBack(p, cache.Get(cn)) {
				continue
			}
			if was, ok := policedBy[cn]; ok && was != loadedObjects(cache.Get(cn)) {
				delete(pushed, cn)
			}
			if last, ok := pushed[p.CommonName()]; !ok || last != fp {
				todo = append(todo, p)
			}
		}
		if len(todo) > 0 && !holding { // a push can take l4routePushTimeout
			drains.setPools(drained, kept, "l4_route: pushing the pools to the l4lbs: not all have them yet")
		}
		for _, p := range todo {
			cn := p.CommonName()
			objects := loadedObjects(cache.Get(cn)) // before the push: a later change is then seen
			err := push(ctx, p, req)
			if len(req.Routes) == 0 && len(req.Policies) == 0 && isUnimplemented(err) {
				err = nil // an agent without port routes: nothing is routed, as asked
			}
			var withheld map[string]string
			if w := (*withheldRoutes)(nil); errors.As(err, &w) {
				withheld, err = w.ports, nil
				logger.Warn("reconcile l4_route: this l4lb cannot apply source policies: the ports that have one are closed there", "node", cn, "withheld", w.ports)
			}
			if err == nil {
				status.SetWithheld("l4_route", cn, gen, withheld)
				gate.set(p)
				delete(policedBy, cn)
				if len(req.Policies) > 0 {
					policedBy[cn] = objects
				}
			}
			status.Record("l4_route", cn, gen, time.Now(), err)
			if err != nil {
				delete(pushed, cn) // retried on the next tick
				logger.Error("reconcile l4_route: pushing the port routes failed", "node", cn, "routes", len(req.Routes), "source_policies", len(req.Policies), "error", err)
				continue
			}
			pushed[cn] = fp
			logger.Info("reconcile l4_route: pushed port routes", "node", cn, "routes", len(req.Routes), "source_policies", len(req.Policies), "unresolved", unresolved, "not_ready", notReady)
		}
		if holding {
			drains.setPools(drained, kept, drainPoolsNotYet)
			return // evaluated again on the next tick, change or connect
		}
		// The l4lbs without this set: the push failed, it connected during this pass, or
		// it is away (its XDP program forwards on without the agent).
		behind := drains.awayL4lbs(broker, known)
		for _, p := range broker.List("l4lb") {
			behind = append(behind, p.CommonName())
		}
		behind = slices.DeleteFunc(behind, func(cn string) bool { last, ok := pushed[cn]; return ok && last == fp })
		all := ""
		if len(behind) > 0 {
			all = "l4_route: may still have the pools of before (push failed, or not connected): " + strings.Join(behind, ", ")
		}
		drains.setPools(drained, kept, all)
	}

	store.OnChange(reconcile)
	ready.OnChange(reconcile)
	drains.OnChange(reconcile)
	broker.OnConnect(func(dpType string, p *peer.Peer) {
		if dpType == "l4lb" {
			mu.Lock()
			delete(pushed, p.CommonName()) // a reconnected l4lb may have restarted: push again
			mu.Unlock()
		}
		reconcile() // any node joining may make a route resolvable
	})

	go func() {
		defer safe.Recover(logger, "l4_route")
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
	}()
	return gate
}

// reportsNotRunning reports whether a node says that its dataplane does not run. One
// that has not said anything yet does not.
func reportsNotRunning(batch *pbstat.StatBatch) bool {
	if batch != nil {
		for _, st := range batch.Stats {
			if st != nil && st.CdnAppRealtime != nil && st.CdnAppRealtime.Appstat != nil {
				app := consts.AppStatus(*st.CdnAppRealtime.Appstat)
				return app != consts.AppStatusRunning && app != consts.AppStatusUnknown
			}
		}
	}
	return false
}

// loadedObjects is the objects a node reports as loaded, "" when it reports none.
func loadedObjects(batch *pbstat.StatBatch) string {
	var out []string
	if batch != nil {
		for _, st := range batch.Stats {
			if st != nil && st.DpObject != nil && st.DpObject.LoadedObjects != nil {
				out = append(out, st.DpObject.LoadedObjects.Items...)
			}
		}
	}
	return strings.Join(out, " ")
}

func fingerprint(req *pb.DataplaneServiceSetFilteredPortRoutesRequest) string {
	var b strings.Builder
	for _, r := range req.Routes {
		fmt.Fprintf(&b, "%s:%d>%s/%x@%s;", r.Proto, r.Port, r.Dest.IpAddr, r.Dest.HardwareAddr, r.Node)
	}
	for _, p := range req.Policies {
		fmt.Fprintf(&b, "%s:%d allow%q deny%q;", p.Proto, p.Port, p.Allow, p.Deny)
	}
	for _, p := range req.Incomplete {
		fmt.Fprintf(&b, "%s:%d keep%d drop%q nodes%q;", p.Proto, p.Port, p.Keep, p.Drop, p.Nodes)
	}
	return b.String()
}

// l4routePolicy is a declaration's source policy as pushed, nil when it has none. It is
// pushed whether or not a node of the route resolves: without a node the port falls
// back to the consistent hash, and the policy still holds there.
func l4routePolicy(it *pbaccess.ResourceL4RouteActionGetResponseDTO) (*pb.PortSourcePolicy, error) {
	pol, err := l4route.ParsePolicy(it.AllowSources, it.DenySources)
	if err != nil || pol.Empty() {
		return nil, err
	}
	proto, port, err := l4route.ParsePort(it.Port)
	if err != nil {
		return nil, err
	}
	return &pb.PortSourcePolicy{Proto: proto, Port: uint32(port), Allow: l4route.Strings(pol.Allow), Deny: l4route.Strings(pol.Deny)}, nil
}

// l4routeRequest is one declaration's share of the push: a PortRoute per member
// of its Target. Each member that does not resolve is appended to unresolved and
// to missing (nil: not collected); a declaration that fails for another reason (a
// bad port) only to unresolved. A member whose readiness is not known yet is sent
// and appended to missing; one that is not ready is appended to notReady. A member
// in maintenance that does not resolve is not missing, unless no other is up: then
// it may be the one that serves. Those in maintenance that stay are added to kept.
// incomplete, nil if there is none, says that a member is left out because its address is
// not known (one of missing, but not of unknown readiness), how many more the pool takes,
// on which machines those members are, and which addresses the l4lb must not keep.
func l4routeRequest(it *pbaccess.ResourceL4RouteActionGetResponseDTO, broker *dpbroker.Broker, cache l4route.StatSource, ready l4route.Readiness, unresolved, missing, notReady *[]string, kept poolDrainNotes) (routes []*pb.PortRoute, incomplete *pb.IncompletePort) {
	t, err := l4route.Resolve(it, broker, cache, ready)
	for _, u := range t.Unresolved {
		m := fmt.Sprintf("%s (%s): %s", it.Name, it.Port, u)
		*unresolved = append(*unresolved, m)
		if missing != nil {
			*missing = append(*missing, m)
		}
	}
	away := slices.Clone(t.Unresolved) // "<selector>: <reason>"
	if missing != nil {
		for _, u := range t.Unknown {
			*missing = append(*missing, fmt.Sprintf("%s (%s): %s", it.Name, it.Port, u))
		}
		if err != nil || t.FailOpen {
			away = append(away, t.DrainedAway...)
			for _, u := range t.DrainedAway {
				*missing = append(*missing, fmt.Sprintf("%s (%s): %s", it.Name, it.Port, u))
			}
		}
	}
	if room := l4route.MaxNodes - len(t.Members); len(away) > 0 && room > 0 {
		incomplete = &pb.IncompletePort{Proto: t.Proto, Port: uint32(t.Port), Keep: uint32(room)}
		for _, u := range away {
			sel, _, _ := strings.Cut(u, ": ")
			incomplete.Nodes = append(incomplete.Nodes, l4route.Machine(sel))
		}
		for _, a := range t.LeftOut {
			incomplete.Drop = append(incomplete.Drop, a.String())
		}
	}
	if kept != nil {
		kept.add(it.Name, it.Port, t)
	}
	if notReady != nil {
		*notReady = append(*notReady, t.NotReadyNotes(fmt.Sprintf("%s (%s)", it.Name, it.Port))...)
	}
	if err != nil {
		if t.Unresolved == nil { // a bad port, not a node
			*unresolved = append(*unresolved, fmt.Sprintf("%s (%s): %v", it.Name, it.Port, err))
		}
		return nil, incomplete
	}
	out := make([]*pb.PortRoute, 0, len(t.Members))
	for _, m := range t.Members {
		out = append(out, &pb.PortRoute{
			Proto: t.Proto,
			Port:  uint32(t.Port),
			Dest:  &pb.Destination{IpAddr: m.Dest.IPAddr.String(), HardwareAddr: m.Dest.HardwareAddr},
			Node:  l4route.Machine(m.Node),
		})
	}
	return out, incomplete
}

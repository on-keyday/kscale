package speaker

import (
	"cmp"
	"context"
	"encoding/hex"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/on-keyday/kscale/bgp/wire"
)

// ReceiverConfig configures a Receiver.
type ReceiverConfig struct {
	LocalAS  uint16
	RouterID netip.Addr
	HoldTime uint16 // proposed hold time in seconds; 0 means 90
	Logger   *slog.Logger
	// GracefulRestart makes the receiver a Graceful Restart helper (RFC 4724
	// 4.2): it advertises the capability with no families and, for a peer that
	// advertised it for a family, keeps the peer's routes of that family as stale
	// when the connection ends without a NOTIFICATION.
	GracefulRestart bool
	// IPv4Only makes the receiver offer IPv4 unicast alone, like a router with no
	// IPv6 unicast configured for the peer; otherwise it offers both families.
	IPv4Only bool
	// StalePathTime limits how long stale routes are kept after the peer's
	// new session comes up without End-of-RIB (the "local timer" of RFC 4724
	// 4.2). 0 means 360s.
	StalePathTime time.Duration
}

// Path is one route a Receiver learned over one session.
type Path struct {
	Session int        // which session announced it (one per accepted connection)
	PeerAS  uint16     // AS from the session's OPEN
	PeerID  netip.Addr // BGP identifier from the session's OPEN
	NextHop netip.Addr
	MED     uint32 // 0 when the UPDATE carried none
	// Stale: the session that announced it has ended and the route is kept
	// for the peer's graceful restart (ReceiverConfig.GracefulRestart).
	Stale bool
}

// Receiver is a passive BGP speaker: it accepts sessions, keeps the IPv4
// and IPv6 unicast routes each one announces, and forgets them when the session ends
// (closed, Cease, hold timer), unless it helps the peer's graceful restart
// (ReceiverConfig.GracefulRestart). It never announces anything itself. kscale
// uses it to stand in for the router in tests; Best shows what a router
// configured for multipath would forward to. Unlike RFC 4724 4.2 it does not
// treat a new connection from a peer whose old session is still Established
// as the end of the old one: tests restart a peer after its session is gone.
type Receiver struct {
	cfg ReceiverConfig
	log *slog.Logger

	mu       sync.Mutex
	nextID   int
	sessions map[int]map[netip.Prefix]Path
	sessUp   int
	// stale is, per peer BGP identifier and family, the routes kept from its
	// last session while it restarts.
	stale map[staleKey]*staleRoutes
	// peerGR is, per peer BGP identifier, the Graceful Restart capability of
	// its last OPEN.
	peerGR map[netip.Addr]peerGR
}

type staleKey struct {
	peerID netip.Addr
	family Family
}

// staleRoutes is one peer's routes of one family kept across its restart. timer is the
// restart timer until the peer's new session comes up, then the stale path
// timer; either deletes the set when it fires.
type staleRoutes struct {
	routes map[netip.Prefix]Path
	timer  *time.Timer
}

func NewReceiver(cfg ReceiverConfig) *Receiver {
	if cfg.HoldTime == 0 {
		cfg.HoldTime = 90
	}
	if cfg.StalePathTime == 0 {
		cfg.StalePathTime = 360 * time.Second
	}
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	return &Receiver{cfg: cfg, log: log, sessions: map[int]map[netip.Prefix]Path{},
		stale: map[staleKey]*staleRoutes{}, peerGR: map[netip.Addr]peerGR{}}
}

// Serve accepts sessions on ln until ctx is done or Accept fails, then closes
// ln, sends Cease on every session and waits for them to end.
func (r *Receiver) Serve(ctx context.Context, ln net.Listener) error {
	var wg sync.WaitGroup
	defer wg.Wait()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel() // runs before wg.Wait: ends the sessions on an Accept error too
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	for {
		nc, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := r.session(ctx, nc)
			r.log.Info("bgp receiver: session ended", "remote", nc.RemoteAddr(), "err", err)
		}()
	}
}

// PeerGracefulRestart is what the last OPEN from the peer with BGP identifier
// id said in its Graceful Restart capability: present, and the F bit for IPv4
// unicast.
func (r *Receiver) PeerGracefulRestart(id netip.Addr) (present, forwarding bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	g := r.peerGR[id]
	return g.present, g.forwarding[IPv4Unicast]
}

// Established is the number of sessions in Established.
func (r *Receiver) Established() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.sessUp
}

// ribsLocked is every set of routes the receiver holds: each session's, then
// each restarting peer's stale ones. Caller holds mu.
func (r *Receiver) ribsLocked() []map[netip.Prefix]Path {
	out := make([]map[netip.Prefix]Path, 0, len(r.sessions)+len(r.stale))
	for _, rib := range r.sessions {
		out = append(out, rib)
	}
	for _, st := range r.stale {
		out = append(out, st.routes)
	}
	return out
}

// Prefixes lists every prefix some session announces or a restarting peer
// left stale, sorted.
func (r *Receiver) Prefixes() []netip.Prefix {
	r.mu.Lock()
	defer r.mu.Unlock()
	seen := map[netip.Prefix]bool{}
	for _, rib := range r.ribsLocked() {
		for p := range rib {
			seen[p] = true
		}
	}
	out := make([]netip.Prefix, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	slices.SortFunc(out, netip.Prefix.Compare)
	return out
}

// Paths lists every path for p, stale ones included (a helper keeps
// forwarding over them), sorted by (MED, next hop, session).
func (r *Receiver) Paths(p netip.Prefix) []Path {
	p = p.Masked()
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []Path
	for _, rib := range r.ribsLocked() {
		if path, ok := rib[p]; ok {
			out = append(out, path)
		}
	}
	slices.SortFunc(out, func(a, b Path) int {
		if c := cmp.Compare(a.MED, b.MED); c != 0 {
			return c
		}
		if c := a.NextHop.Compare(b.NextHop); c != 0 {
			return c
		}
		return cmp.Compare(a.Session, b.Session)
	})
	return out
}

// Best is the subset of Paths(p) a multipath router would forward over: the
// paths with the lowest MED. It assumes what kscale's speakers give it: one
// neighbor AS, so the MEDs are comparable (RFC 4271 9.1.2.2 c), and equal
// LOCAL_PREF and AS_PATH length; it does not implement the rest of the
// decision process. Empty when no session announces p.
func (r *Receiver) Best(p netip.Prefix) []Path {
	paths := r.Paths(p)
	if len(paths) == 0 {
		return nil
	}
	n := 1
	for n < len(paths) && paths[n].MED == paths[0].MED {
		n++
	}
	return paths[:n]
}

// NextHops is the next hops of Best(p), sorted.
func (r *Receiver) NextHops(p netip.Prefix) []netip.Addr {
	var out []netip.Addr
	for _, path := range r.Best(p) {
		out = append(out, path.NextHop)
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return slices.Compact(out)
}

func (r *Receiver) session(ctx context.Context, nc net.Conn) (err error) {
	defer nc.Close()
	done := make(chan struct{})
	defer close(done)
	c := &conn{c: nc, log: r.log}
	msgs := readLoop(nc, done)

	// Active open from the peer: its OPEN comes first.
	p, err := c.next(ctx, msgs, 4*time.Minute)
	if err != nil {
		return c.notify(err)
	}
	if p.Header.Type != wire.BGPType_Open {
		return c.notify(&NotificationError{Code: 5})
	}
	o := p.Open()
	hold, err := checkOpen(o, 0, r.cfg.HoldTime)
	if err != nil {
		return c.notify(err)
	}
	if err := checkPeerID(o, r.cfg.LocalAS, r.cfg.RouterID); err != nil {
		return c.notify(err)
	}
	peerAS, peerID := o.As, idAddr(o.Id)
	// The peer's routes outlive the connection only when both sides advertised
	// the capability, and then only in the families the peer named in it (RFC
	// 4724 4.2).
	peerGR := gracefulRestartOf(o.Options)
	helping := r.cfg.GracefulRestart && peerGR.present
	offer := Families
	if r.cfg.IPv4Only {
		offer = []Family{IPv4Unicast}
	}
	families := familiesOf(o.Options)
	for _, f := range Families {
		families[f] = families[f] && slices.Contains(offer, f)
	}
	var gr *openGR
	if r.cfg.GracefulRestart {
		gr = &openGR{} // helper only: no families
	}
	if err := c.send(encodeOpen(r.cfg.LocalAS, r.cfg.HoldTime, r.cfg.RouterID, offer, gr)); err != nil {
		return err
	}
	if err := c.send(encodeKeepalive()); err != nil {
		return err
	}
	holdDur := holdDuration(hold)
	p, err = c.next(ctx, msgs, holdDur)
	if err != nil {
		return c.notify(err)
	}
	if p.Header.Type != wire.BGPType_Keepalive {
		return c.notify(&NotificationError{Code: 5})
	}

	r.mu.Lock()
	r.nextID++
	id := r.nextID
	rib := map[netip.Prefix]Path{}
	r.sessions[id] = rib
	r.sessUp++
	r.peerGR[peerID] = peerGR
	for _, f := range Families {
		r.restartedLocked(staleKey{peerID, f}, helping && peerGR.forwarding[f])
	}
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		delete(r.sessions, id)
		r.sessUp--
		// A NOTIFICATION either way, or the receiver shutting down (Cease),
		// ends the session the normal way (RFC 4724 4.2; no N bit, RFC 8538).
		var ne *NotificationError
		if helping && !errors.As(err, &ne) && ctx.Err() == nil {
			for _, f := range Families {
				if peerGR.families[f] {
					r.keepStaleLocked(staleKey{peerID, f}, rib, peerGR.restartTime)
				}
			}
			return
		}
		for _, f := range Families {
			r.dropStaleLocked(staleKey{peerID, f})
		}
	}()
	r.log.Info("bgp receiver: established", "remote", nc.RemoteAddr(), "as", peerAS, "id", peerID, "hold", hold, "graceful_restart", helping)

	expired, keepalive, resetHold, stopTimers := holdTimer(hold)
	defer stopTimers()
	for {
		select {
		case <-ctx.Done():
			c.send(encodeNotification(6, 2, nil))
			return ctx.Err()
		case <-keepalive:
			if err := c.send(encodeKeepalive()); err != nil {
				return err
			}
		case <-expired:
			return c.notify(&NotificationError{Code: 4})
		case m := <-msgs:
			var me *malformedError
			if errors.As(m.err, &me) {
				// Unlike the speaker, the receiver keeps routes, and the
				// generated reader's error does not say where the NLRI is, so
				// treat-as-withdraw (RFC 7606) is out of reach: reset.
				r.log.Warn("bgp receiver: unreadable message", "remote", nc.RemoteAddr(), "err", me.Err, "msg", hex.EncodeToString(me.Msg))
				if me.Type == wire.BGPType_Update {
					return c.notify(&NotificationError{Code: 3}) // UPDATE message error, unspecific
				}
				return c.notify(&NotificationError{Code: 5})
			}
			if m.err != nil {
				return c.notify(m.err)
			}
			resetHold()
			switch m.pkt.Header.Type {
			case wire.BGPType_Keepalive:
			case wire.BGPType_Update:
				u := m.pkt.Update()
				if f, ok := endOfRIBOf(u); ok {
					r.endOfRIB(staleKey{peerID, f})
					continue
				}
				if err := r.apply(id, peerAS, peerID, families, u); err != nil {
					return c.notify(err)
				}
			case wire.BGPType_Notification:
				n := m.pkt.Notification()
				return &NotificationError{Code: n.Code, Subcode: n.Subcode, Data: n.Data, FromPeer: true}
			default:
				return c.notify(&NotificationError{Code: 5})
			}
		}
	}
}

var errMissingNextHop = &NotificationError{Code: 3, Subcode: 3, Data: []byte{uint8(wire.AttributeCode_NEXT_HOP)}}

// errAttributeList: an attribute that may appear once appears twice (RFC 7606 3 g).
var errAttributeList = &NotificationError{Code: 3, Subcode: 1}

// apply updates session id's routes from one UPDATE: withdrawals first, then
// the announced NLRI with the UPDATE's attributes (RFC 4271 3.1, 9; for
// MP_REACH_NLRI and MP_UNREACH_NLRI RFC 4760 3 and 4). families is what the
// session carries: the MP attributes of another one are ignored. Of the UPDATE
// error checks (RFC 4271 6.3, RFC 7606) a missing NEXT_HOP, a bad prefix, a
// repeated MP attribute and a next hop that is no host address (CheckNextHop) are
// enforced.
func (r *Receiver) apply(id int, peerAS uint16, peerID netip.Addr, families familySet, u *wire.Update) error {
	badPrefix := &NotificationError{Code: 3, Subcode: 10} // invalid network field
	withdrawn, err := fromPrefixes(IPv4Unicast, u.WithdrawnRoutes.Data)
	if err != nil {
		return badPrefix
	}
	announced, err := fromPrefixes(IPv4Unicast, u.Nlri)
	if err != nil {
		return badPrefix
	}
	path := Path{Session: id, PeerAS: peerAS, PeerID: peerID}
	var reach *wire.MPReachNLRI
	var unreach *wire.MPUnreachNLRI
	for i := range u.PathAttr.Data {
		a := &u.PathAttr.Data[i]
		if nh := a.NextHop(); nh != nil {
			path.NextHop = netip.AddrFrom4(*nh)
			if len(announced) > 0 && CheckNextHop(IPv4Unicast, path.NextHop) != nil {
				b, err := a.Append(nil)
				if err != nil {
					return err
				}
				return &NotificationError{Code: 3, Subcode: 8, Data: b} // invalid NEXT_HOP attribute
			}
		}
		if med := a.MultiExitDisc(); med != nil {
			path.MED = *med
		}
		if mp := a.MpReachNlri(); mp != nil {
			if reach != nil {
				return errAttributeList
			}
			reach = mp
		}
		if mp := a.MpUnreachNlri(); mp != nil {
			if unreach != nil {
				return errAttributeList
			}
			unreach = mp
		}
	}
	if len(announced) > 0 && !path.NextHop.IsValid() {
		return errMissingNextHop
	}
	learned := map[netip.Prefix]Path{}
	for _, p := range announced {
		learned[p] = path
	}
	if unreach != nil {
		if f, ok := familyOf(unreach.Afi, unreach.Safi); ok && families[f] {
			ps, err := fromPrefixes(f, unreach.Withdrawn)
			if err != nil {
				return badPrefix
			}
			withdrawn = append(withdrawn, ps...)
		} else {
			r.log.Warn("bgp receiver: withdrawal in a family the session does not carry ignored", "afi", unreach.Afi, "safi", unreach.Safi)
		}
	}
	if reach != nil {
		if f, ok := familyOf(reach.Afi, reach.Safi); ok && families[f] {
			ps, err := fromPrefixes(f, reach.Nlri)
			if err != nil {
				return badPrefix
			}
			// IPv6: the global address, or that and the link-local one (RFC 2545 3).
			nh := reach.NextHop
			if f == IPv6Unicast && len(nh) == 32 {
				nh = nh[:16]
			}
			mpPath := path
			mpPath.NextHop, _ = netip.AddrFromSlice(nh)
			if CheckNextHop(f, mpPath.NextHop) != nil {
				return &NotificationError{Code: 3, Subcode: 9} // optional attribute error (RFC 4760 7)
			}
			for _, p := range ps {
				learned[p] = mpPath
			}
		} else {
			r.log.Warn("bgp receiver: routes in a family the session does not carry ignored", "afi", reach.Afi, "safi", reach.Safi)
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	rib, ok := r.sessions[id]
	if !ok {
		return errors.New("bgp receiver: session gone")
	}
	// What the new session says about a prefix replaces the stale route for it
	// (RFC 4724 4.2).
	dropStale := func(p netip.Prefix) {
		for _, f := range Families {
			if st := r.stale[staleKey{peerID, f}]; st != nil {
				delete(st.routes, p)
			}
		}
	}
	for _, p := range withdrawn {
		delete(rib, p)
		dropStale(p)
	}
	for p, path := range learned {
		rib[p] = path
		dropStale(p)
	}
	return nil
}

// keepStaleLocked keeps a restarting peer's routes of k's family in rib as stale
// for its restart time. Routes still stale from an earlier restart are deleted
// (consecutive restarts, RFC 4724 4.2). Caller holds mu.
func (r *Receiver) keepStaleLocked(k staleKey, rib map[netip.Prefix]Path, restartTime uint16) {
	r.dropStaleLocked(k)
	st := &staleRoutes{routes: map[netip.Prefix]Path{}}
	for p, path := range rib {
		if f, err := prefixFamily(p); err == nil && f == k.family {
			path.Stale = true
			st.routes[p] = path
		}
	}
	if restartTime == 0 || len(st.routes) == 0 {
		return
	}
	r.stale[k] = st
	st.timer = r.expireStale(k, st, time.Duration(restartTime)*time.Second, "restart time passed without a new session")
	r.log.Info("bgp receiver: peer restarting, routes kept as stale", "id", k.peerID, "family", k.family.String(), "routes", len(st.routes), "restart_time", restartTime)
}

// expireStale deletes st after d, unless it has been replaced or dropped.
func (r *Receiver) expireStale(k staleKey, st *staleRoutes, d time.Duration, why string) *time.Timer {
	return time.AfterFunc(d, func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.stale[k] == st {
			delete(r.stale, k)
			r.log.Info("bgp receiver: stale routes deleted", "id", k.peerID, "family", k.family.String(), "routes", len(st.routes), "why", why)
		}
	})
}

// restartedLocked handles a restarting peer's new session for one family: with
// the F bit for it the family's stale routes stay until its End-of-RIB (or the
// stale path timer); without it, or without the capability, they go at once (RFC
// 4724 4.2). Caller holds mu.
func (r *Receiver) restartedLocked(k staleKey, forwarding bool) {
	st := r.stale[k]
	if st == nil {
		return
	}
	st.timer.Stop()
	if !forwarding {
		r.dropStaleLocked(k)
		r.log.Info("bgp receiver: restarted peer did not keep its forwarding state, stale routes deleted", "id", k.peerID, "family", k.family.String())
		return
	}
	st.timer = r.expireStale(k, st, r.cfg.StalePathTime, "no End-of-RIB within the stale path time")
}

// endOfRIB deletes the routes of k's family the peer left stale and did not
// announce again.
func (r *Receiver) endOfRIB(k staleKey) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if st := r.stale[k]; st != nil {
		r.log.Info("bgp receiver: end-of-rib, stale routes deleted", "id", k.peerID, "family", k.family.String(), "routes", len(st.routes))
	}
	r.dropStaleLocked(k)
}

func (r *Receiver) dropStaleLocked(k staleKey) {
	if st := r.stale[k]; st != nil {
		st.timer.Stop()
		delete(r.stale, k)
	}
}

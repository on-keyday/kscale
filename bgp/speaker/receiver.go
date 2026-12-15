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
}

// Path is one route a Receiver learned over one session.
type Path struct {
	Session int        // which session announced it (one per accepted connection)
	PeerAS  uint16     // AS from the session's OPEN
	PeerID  netip.Addr // BGP identifier from the session's OPEN
	NextHop netip.Addr
	MED     uint32 // 0 when the UPDATE carried none
}

// Receiver is a passive BGP speaker: it accepts sessions, keeps the IPv4
// unicast routes each one announces, and forgets them when the session ends
// (closed, Cease, hold timer). It never announces anything itself. kscale uses
// it to stand in for the router in tests; Best shows what a router configured
// for multipath would forward to.
type Receiver struct {
	cfg ReceiverConfig
	log *slog.Logger

	mu       sync.Mutex
	nextID   int
	sessions map[int]map[netip.Prefix]Path
	sessUp   int
}

func NewReceiver(cfg ReceiverConfig) *Receiver {
	if cfg.HoldTime == 0 {
		cfg.HoldTime = 90
	}
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	return &Receiver{cfg: cfg, log: log, sessions: map[int]map[netip.Prefix]Path{}}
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

// Established is the number of sessions in Established.
func (r *Receiver) Established() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.sessUp
}

// Prefixes lists every prefix some session announces, sorted.
func (r *Receiver) Prefixes() []netip.Prefix {
	r.mu.Lock()
	defer r.mu.Unlock()
	seen := map[netip.Prefix]bool{}
	for _, rib := range r.sessions {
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

// Paths lists every path for p, sorted by (MED, next hop, session).
func (r *Receiver) Paths(p netip.Prefix) []Path {
	p = p.Masked()
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []Path
	for _, rib := range r.sessions {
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

func (r *Receiver) session(ctx context.Context, nc net.Conn) error {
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
	peerAS, peerID := o.As, idAddr(o.Id)
	if err := c.send(encodeOpen(r.cfg.LocalAS, r.cfg.HoldTime, r.cfg.RouterID)); err != nil {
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
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.sessions, id)
		r.sessUp--
		r.mu.Unlock()
	}()
	r.log.Info("bgp receiver: established", "remote", nc.RemoteAddr(), "as", peerAS, "id", peerID, "hold", hold)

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
				if err := r.apply(id, peerAS, peerID, m.pkt.Update()); err != nil {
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

// apply updates session id's routes from one UPDATE: withdrawals first, then
// the announced NLRI with the UPDATE's attributes (RFC 4271 3.1, 9). Of the
// UPDATE error checks (RFC 4271 6.3) only a missing NEXT_HOP is enforced.
func (r *Receiver) apply(id int, peerAS uint16, peerID netip.Addr, u *wire.Update) error {
	var withdrawn, announced []netip.Prefix
	for _, w := range u.WithdrawnRoutes.Data {
		p, err := fromPrefix(w)
		if err != nil {
			return &NotificationError{Code: 3, Subcode: 10} // invalid network field
		}
		withdrawn = append(withdrawn, p)
	}
	for _, w := range u.Nlri {
		p, err := fromPrefix(w)
		if err != nil {
			return &NotificationError{Code: 3, Subcode: 10}
		}
		announced = append(announced, p)
	}
	path := Path{Session: id, PeerAS: peerAS, PeerID: peerID}
	for i := range u.PathAttr.Data {
		a := &u.PathAttr.Data[i]
		if nh := a.NextHop(); nh != nil {
			path.NextHop = netip.AddrFrom4(*nh)
		}
		if med := a.MultiExitDisc(); med != nil {
			path.MED = *med
		}
	}
	if len(announced) > 0 && !path.NextHop.IsValid() {
		return errMissingNextHop
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	rib, ok := r.sessions[id]
	if !ok {
		return errors.New("bgp receiver: session gone")
	}
	for _, p := range withdrawn {
		delete(rib, p)
	}
	for _, p := range announced {
		rib[p] = path
	}
	return nil
}

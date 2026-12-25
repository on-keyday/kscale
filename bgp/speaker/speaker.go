package speaker

import (
	"bytes"
	"cmp"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/on-keyday/kscale/bgp/wire"
)

type Config struct {
	Peer string // host:port of the peer; the speaker always dials
	// LocalAddr is the IPv4 address to dial from: a router takes a session only from
	// an address it has as a neighbor. The zero Addr leaves the choice to the kernel's
	// routes, which may take any address of a node that has several.
	LocalAddr netip.Addr
	LocalAS   uint16
	PeerAS    uint16
	RouterID  netip.Addr
	HoldTime  uint16 // proposed hold time in seconds; 0 means 90
	// RetryMin is the first wait before redialing after a session ends; it
	// doubles up to RetryMax, and starts over after a session that lasted (see
	// redial). 0 means 5s.
	RetryMin time.Duration
	RetryMax time.Duration // 0 means one minute
	Logger   *slog.Logger
	// GracefulRestart, with a RestartTime, has the speaker advertise the
	// Graceful Restart capability (RFC 4724) for every family it carries.
	GracefulRestart GracefulRestart
	// Protection guards the TCP session (GTSM, TCP MD5). The zero value: nothing.
	Protection Protection
}

// GracefulRestart configures the speaker's side of RFC 4724.
//
// The speaker advertises the capability on every OPEN, with the R bit on the
// OPENs before its first Established session (a new Speaker is a restarted
// BGP process as far as the peer can tell) and the F bit set from Forwarding.
// It sends End-of-RIB for each family once that family's route set is complete
// (SetPendingRoutes). A Run ended with ErrRestart closes the connection
// without a NOTIFICATION when the peer advertised the capability too, so the
// peer keeps our routes, marked stale, for RestartTime (RFC 4724 4.2). The N
// bit of RFC 8538 is not advertised: any NOTIFICATION, a hold timer expiry
// included, still makes the peer drop our routes at once.
type GracefulRestart struct {
	// RestartTime is how long, in seconds, the peer keeps our routes after the
	// connection closes without a NOTIFICATION, waiting for a new session.
	// 0: the capability is not advertised. At most 4095.
	RestartTime uint16
	// Forwarding says whether the forwarding state for the routes we announce
	// was kept across the previous restart (the F bit, of every family alike);
	// asked on each OPEN.
	// nil: never. A peer that gets F = 0 drops our stale routes at once.
	Forwarding ForwardingState
}

// ForwardingState reports whether the data plane behind the announced routes
// still forwards.
type ForwardingState interface {
	ForwardingPreserved() bool
}

// ErrRestart, as the cause of the context Run was given (context.WithCancelCause),
// asks the speaker to leave for a restart: see GracefulRestart.
var ErrRestart = errors.New("bgp: speaker leaving for a restart")

// Route is one route the speaker originates.
type Route struct {
	Prefix  netip.Prefix // IPv4 or IPv6; masked by SetRoutes
	NextHop netip.Addr   // of Prefix's family (CheckNextHop); need not be the speaker's own address (RFC 4271 5.1.3)
	MED     uint32       // MULTI_EXIT_DISC; the peer prefers the lower
}

// Speaker keeps one session to Config.Peer and makes the peer's view of our
// announcements match the set given to SetRoutes. When the session ends the
// peer drops every route it learned over it; that is how a stopped speaker
// withdraws. The exception is a restart under graceful restart
// (Config.GracefulRestart): the peer keeps the routes, stale, until the
// restarted speaker's End-of-RIB or the restart time.
type Speaker struct {
	cfg     Config
	log     *slog.Logger
	mu      sync.Mutex
	want    map[netip.Prefix]Route
	pending familySet // families whose part of want is not the whole set yet: End-of-RIB is held (under mu)
	changed chan struct{}
	// pathDown carries PathDown's reason to the session's goroutine.
	pathDown chan string
	pathUp   chan struct{} // PathUp, for the wait before a redial
	status   Status        // under mu
	// dialTimeout bounds one attempt to connect, and under GTSM the wait for the
	// peer's OPEN after it.
	dialTimeout time.Duration
	// restarted: no session of this Speaker has reached Established yet (the
	// R bit). Only the Run goroutine touches it.
	restarted bool
}

// Status is what the speaker can tell about its session.
type Status struct {
	// Established: the session is in Established.
	Established bool
	// Since is when the session reached Established (zero when not).
	Since time.Time
	// Advertised is what the peer has been sent and not withdrawn in the
	// current session, sorted (empty when not Established).
	Advertised []netip.Prefix
	// NotOffered is the prefixes that are wanted but not sent, because the peer
	// did not offer their family in the current session's OPEN, sorted (empty
	// when not Established).
	NotOffered []netip.Prefix
	// LastError is why the last session ended or a dial failed ("" before
	// the first failure; kept while a later session is up).
	LastError string
	// UpdatesDiscarded counts the UPDATEs from the peer that the generated
	// reader refused and that were dropped with the session kept, over the
	// speaker's lifetime (see readPacket).
	UpdatesDiscarded uint64
	// LastDiscard is why the last of them could not be read ("" before the
	// first).
	LastDiscard string
	// GracefulRestart: both sides advertised the Graceful Restart capability
	// in the current session (false when not Established).
	GracefulRestart bool
	// EndOfRIBSent: End-of-RIB was sent in the current session, for every family
	// both sides carry.
	EndOfRIBSent bool
	// HeldUntil is until when, with no session Established, the peer may keep routes
	// of ours as stale for graceful restart: the restart time from the end of the last
	// session, unless the peer ended it with a NOTIFICATION or does not help graceful
	// restart; before the first one, from New, as the peer may have some from a
	// speaker before this one.
	HeldUntil time.Time
}

// Status returns the session's current state.
func (s *Speaker) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.status
	st.Advertised, st.NotOffered = slices.Clone(st.Advertised), slices.Clone(st.NotOffered)
	return st
}

func (s *Speaker) setStatus(f func(st *Status)) {
	s.mu.Lock()
	f(&s.status)
	s.mu.Unlock()
}

func New(cfg Config) *Speaker {
	if cfg.HoldTime == 0 {
		cfg.HoldTime = 90
	}
	if cfg.RetryMin == 0 {
		cfg.RetryMin = 5 * time.Second
	}
	if cfg.RetryMax == 0 {
		cfg.RetryMax = time.Minute
	}
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	s := &Speaker{cfg: cfg, log: log, want: map[netip.Prefix]Route{}, pending: setOf(Families...),
		changed: make(chan struct{}, 1), pathDown: make(chan string, 1), pathUp: make(chan struct{}, 1), dialTimeout: 10 * time.Second, restarted: true}
	s.status.HeldUntil = s.heldFromNow()
	return s
}

// heldFromNow is until when a peer that starts to keep our routes as stale now keeps them.
func (s *Speaker) heldFromNow() time.Time {
	return time.Now().Add(time.Duration(s.cfg.GracefulRestart.RestartTime) * time.Second)
}

// PathDown tells the speaker that the path to the peer has failed (BFD, RFC 5882 10.2).
// An Established session ends at once, with a Cease / BFD Down NOTIFICATION (RFC 9384)
// that a peer it still reaches gets, and the speaker redials; without it the session
// would hang until the hold timer, and the routes would not come back before that. With
// no session Established it does nothing. reason goes into Status.LastError. See PathUp.
func (s *Speaker) PathDown(reason string) {
	select {
	case s.pathDown <- reason:
	default: // one is on its way already
	}
}

// PathUp tells the speaker that the path to the peer works (again): if it is waiting to
// redial it does so at once, and not only when the backoff of a long outage is over.
func (s *Speaker) PathUp() {
	select {
	case s.pathUp <- struct{}{}:
	default:
	}
}

// SetRoutes replaces the set of routes to announce. A prefix given twice keeps
// the last route. A set with a route whose next hop does not fit its prefix's
// family (CheckNextHop), or is the peer itself, is refused as a whole. The set is complete: once it is announced the
// speaker sends End-of-RIB for each family, if it has not in this session.
// Routes of a family the peer does not offer are kept back (Status.NotOffered)
// and do not hinder the others.
func (s *Speaker) SetRoutes(routes []Route) error {
	return s.SetPendingRoutes(routes)
}

// SetPendingRoutes is SetRoutes for a set that is not complete yet in the
// families of pending: their routes are announced, but their End-of-RIB is held
// back until a call that does not name them. Until then a peer that kept our
// routes from before a restart (GracefulRestart) keeps the ones of that family
// not announced again, as stale. Once a family's End-of-RIB is sent, naming it
// changes nothing for the rest of the session.
func (s *Speaker) SetPendingRoutes(routes []Route, pending ...Family) error {
	want := make(map[netip.Prefix]Route, len(routes))
	for _, r := range routes {
		f, err := prefixFamily(r.Prefix)
		if err != nil {
			return err
		}
		if err := CheckNextHop(f, r.NextHop); err != nil {
			return fmt.Errorf("bgp: route %v: %w", r.Prefix, err)
		}
		if peer, err := netip.ParseAddrPort(s.cfg.Peer); err == nil && r.NextHop == peer.Addr() {
			return fmt.Errorf("bgp: route %v: next hop %v is the peer itself (RFC 4271 5.1.3)", r.Prefix, r.NextHop)
		}
		r.Prefix = r.Prefix.Masked()
		want[r.Prefix] = r
	}
	s.mu.Lock()
	s.want, s.pending = want, setOf(pending...)
	s.mu.Unlock()
	select {
	case s.changed <- struct{}{}:
	default:
	}
	return nil
}

// wanted is the routes to announce to a peer that offers families, the sorted
// prefixes of the families it does not offer, and the families still pending.
func (s *Speaker) wanted(families familySet) (want map[netip.Prefix]Route, notOffered []netip.Prefix, pending familySet) {
	s.mu.Lock()
	defer s.mu.Unlock()
	want = make(map[netip.Prefix]Route, len(s.want))
	for p, r := range s.want {
		if f, err := prefixFamily(p); err != nil || !families[f] {
			notOffered = append(notOffered, p)
			continue
		}
		want[p] = r
	}
	slices.SortFunc(notOffered, netip.Prefix.Compare)
	return want, notOffered, s.pending
}

// validate refuses a configuration that could only produce an OPEN the peer
// must reject, before anything is dialed.
func (c *Config) validate() error {
	if !c.RouterID.Is4() || c.RouterID.IsUnspecified() {
		return fmt.Errorf("bgp: router id %v must be a non-zero IPv4 address", c.RouterID)
	}
	if c.LocalAddr.IsValid() && !c.LocalAddr.Is4() {
		return fmt.Errorf("bgp: local address %v must be an IPv4 address", c.LocalAddr)
	}
	if c.LocalAS == 0 {
		return errors.New("bgp: local AS must be set")
	}
	if c.HoldTime == 1 || c.HoldTime == 2 {
		return fmt.Errorf("bgp: hold time %d: must be 0 or at least 3 (RFC 4271 4.2)", c.HoldTime)
	}
	if c.GracefulRestart.RestartTime > 4095 {
		return fmt.Errorf("bgp: restart time %d: at most 4095 seconds (RFC 4724 3)", c.GracefulRestart.RestartTime)
	}
	return c.Protection.Check()
}

// redial is how long the speaker waits before it dials again: min, doubled with each
// failure up to max.
//
// Reaching Established does not end a row of failures by itself: a peer that takes every
// session and ends it at once (over its prefix limit, say) would be dialed every min for
// ever (RFC 4271 8.1.1, DampPeerOscillations). Only a session that lasted max does. One
// that ended before is counted apart from the dials that got no session, so that the
// first after a long outage of the peer does not wait as long as the outage has made it.
type redial struct {
	min, max time.Duration
	next     time.Duration // the next wait
	short    time.Duration // the wait after the next session that does not last
}

func newRedial(first, longest time.Duration) *redial {
	return &redial{min: first, max: longest, next: first, short: first}
}

// wait is the wait after an attempt that ended; established and lasted say whether it
// reached Established and for how long.
func (r *redial) wait(established bool, lasted time.Duration) time.Duration {
	if established {
		if lasted >= r.max {
			r.short = r.min
		}
		r.next = r.short
		r.short = min(r.short*2, r.max)
	}
	d := r.next
	r.next = min(r.next*2, r.max)
	return d
}

// pathUp: the path to the peer works again, so the dials that failed before say nothing
// any more. Sessions that did not last still count.
func (r *redial) pathUp() { r.next = r.min }

// Run keeps a session up until ctx is done, reconnecting with backoff (redial). When ctx
// is done it sends a Cease NOTIFICATION, so the peer drops our routes at once
// rather than at hold-timer expiry; but when ctx was cancelled with ErrRestart
// as its cause and graceful restart was negotiated in the session, it closes
// the connection without one, so the peer keeps our routes for the restart
// time (GracefulRestart).
func (s *Speaker) Run(ctx context.Context) error {
	if err := s.cfg.validate(); err != nil {
		return err
	}
	backoff := newRedial(s.cfg.RetryMin, s.cfg.RetryMax)
	for {
		established := false
		var lasted time.Duration
		err := s.session(ctx, &established)
		s.setStatus(func(st *Status) {
			var ne *NotificationError
			if established {
				lasted = time.Since(st.Since)
				st.HeldUntil = time.Time{}
				// One that we sent may not have arrived (the path was dead).
				if st.GracefulRestart && !(errors.As(err, &ne) && ne.FromPeer) {
					st.HeldUntil = s.heldFromNow()
				}
			}
			st.Established, st.Since, st.Advertised, st.NotOffered = false, time.Time{}, nil, nil
			st.GracefulRestart, st.EndOfRIBSent = false, false
			if err != nil && ctx.Err() == nil {
				st.LastError = err.Error()
			}
		})
		if ctx.Err() != nil {
			return ctx.Err()
		}
		wait := backoff.wait(established, lasted)
		s.log.Warn("bgp session ended", "peer", s.cfg.Peer, "err", err, "retry_in", wait)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-s.pathUp:
			backoff.pathUp()
		case <-time.After(wait):
		}
	}
}

// NotificationError is a NOTIFICATION, sent by us or received from the peer.
type NotificationError struct {
	Code, Subcode uint8
	Data          []byte
	FromPeer      bool
}

func (e *NotificationError) Error() string {
	who := "sent"
	if e.FromPeer {
		who = "received"
	}
	return fmt.Sprintf("bgp notification %s: code %d subcode %d data %x", who, e.Code, e.Subcode, e.Data)
}

type readResult struct {
	pkt wire.BGPPacket
	err error
}

// maxMessageLen is the largest BGP message (RFC 4271 4.1).
const maxMessageLen = 4096

// minMessageLen is the smallest Length each message type may carry (RFC 4271
// 4.2-4.5); a KEEPALIVE must be exactly this long.
var minMessageLen = map[wire.BGPType]uint16{
	wire.BGPType_Open:         29,
	wire.BGPType_Update:       23,
	wire.BGPType_Notification: 21,
	wire.BGPType_Keepalive:    headerLen,
}

// Where the header's Length and Type fields sit, to quote them back in a
// NOTIFICATION's data (RFC 4271 6.1): the octets as received, not re-encoded.
const (
	lengthOff = len(marker)
	typeOff   = lengthOff + 2
)

// malformedError is a message whose header was sound but whose body the
// generated reader refused. The whole message was consumed, so the next one
// starts right after it and the session may go on.
type malformedError struct {
	Type wire.BGPType
	Msg  []byte // the whole message, header included
	Err  error  // the generated reader's error
}

func (e *malformedError) Error() string {
	return fmt.Sprintf("bgp: unreadable %v message (%d octets): %v", e.Type, len(e.Msg), e.Err)
}

func (e *malformedError) Unwrap() error { return e.Err }

// readPacket reads one message and keeps the framing whatever the body holds:
// it checks the header (RFC 4271 6.1), reads exactly Length octets, and only
// then decodes them with the generated reader.
//   - A header error is a *NotificationError (1/1, 1/2 or 1/3 with the data
//     6.1 asks for) for the caller to send; where the next message starts is
//     then unknown, so the session must end.
//   - A body the generated reader refuses is a *malformedError carrying the
//     header (in the returned packet) and the raw message.
//   - Anything else is the connection's error.
func readPacket(r io.Reader) (wire.BGPPacket, error) {
	var hb [headerLen]byte
	if _, err := io.ReadFull(r, hb[:]); err != nil {
		return wire.BGPPacket{}, err
	}
	if !bytes.Equal(hb[:len(marker)], marker[:]) {
		return wire.BGPPacket{}, &NotificationError{Code: 1, Subcode: 1} // connection not synchronized
	}
	var h wire.BGPHeader
	if err := h.DecodeExact(hb[:]); err != nil {
		return wire.BGPPacket{}, err // the marker was checked: not expected
	}
	badLength := &NotificationError{Code: 1, Subcode: 2, Data: slices.Clone(hb[lengthOff:typeOff])}
	if h.Length < headerLen || h.Length > maxMessageLen {
		return wire.BGPPacket{}, badLength
	}
	minLen, known := minMessageLen[h.Type]
	if !known {
		return wire.BGPPacket{}, &NotificationError{Code: 1, Subcode: 3, Data: slices.Clone(hb[typeOff:])}
	}
	if h.Length < minLen || (h.Type == wire.BGPType_Keepalive && h.Length != headerLen) {
		return wire.BGPPacket{}, badLength
	}
	msg := make([]byte, h.Length)
	copy(msg, hb[:])
	if _, err := io.ReadFull(r, msg[headerLen:]); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return wire.BGPPacket{}, err
	}
	// DecodeExactCopy runs the generated stream reader over msg. Not
	// DecodeExact: in the generated slice decoder a subrange that is longer
	// than its contents is not an error (a 5-octet NEXT_HOP decodes as its
	// first 4), where the stream reader refuses it, as it always did here.
	var p wire.BGPPacket
	if err := p.DecodeExactCopy(msg); err != nil {
		return wire.BGPPacket{Header: h}, &malformedError{Type: h.Type, Msg: msg, Err: err}
	}
	// It has one gap: a list whose last element is cut (a prefix, a capability, an
	// AS_PATH segment) can read as a list without that element, as the io.EOF from
	// within the element is also how a list ends. What was read is then shorter than
	// the message and its length fields say, and EncodedSize checks those.
	n, err := p.EncodedSize()
	if err == nil && n != len(msg) {
		err = fmt.Errorf("%d of %d octets read", n, len(msg))
	}
	if err != nil {
		return wire.BGPPacket{Header: h}, &malformedError{Type: h.Type, Msg: msg, Err: fmt.Errorf("a list is cut: %w", err)}
	}
	return p, nil
}

// readLoop reads messages from nc into the returned channel until a read
// fails or done is closed. A *malformedError does not stop it: the framing
// survives it (readPacket). The session owner closes done, then nc, so the
// reader never blocks on a channel nobody drains.
func readLoop(nc net.Conn, done <-chan struct{}) <-chan readResult {
	msgs := make(chan readResult, 8)
	go func() {
		for {
			p, err := readPacket(nc)
			select {
			case msgs <- readResult{p, err}:
			case <-done:
				return
			}
			var me *malformedError
			if err != nil && !errors.As(err, &me) {
				return
			}
		}
	}()
	return msgs
}

type conn struct {
	c   net.Conn
	log *slog.Logger
}

func (c *conn) send(b []byte, err error) error {
	if err != nil {
		return err
	}
	c.c.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err = c.c.Write(b)
	return err
}

// notify sends a NOTIFICATION for err when err is one we generated, then
// returns err.
func (c *conn) notify(err error) error {
	var ne *NotificationError
	if errors.As(err, &ne) && !ne.FromPeer {
		if serr := c.send(encodeNotification(ne.Code, ne.Subcode, ne.Data)); serr != nil {
			c.log.Warn("bgp: sending notification failed", "err", serr)
		}
	}
	return err
}

// next waits at most timeout for one message. A received NOTIFICATION comes
// back as a *NotificationError with FromPeer set; ctx done sends Cease.
func (c *conn) next(ctx context.Context, msgs <-chan readResult, timeout time.Duration) (wire.BGPPacket, error) {
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case <-ctx.Done():
		c.send(encodeNotification(6, 2, nil)) // cease, administrative shutdown
		return wire.BGPPacket{}, ctx.Err()
	case <-t.C:
		return wire.BGPPacket{}, &NotificationError{Code: 4} // hold timer expired
	case r := <-msgs:
		var me *malformedError
		if errors.As(r.err, &me) {
			// Before Established only an OPEN or a KEEPALIVE is expected, and a
			// KEEPALIVE has no body to refuse.
			c.log.Warn("bgp: unreadable message before Established", "err", me.Err, "type", me.Type, "msg", hex.EncodeToString(me.Msg))
			if me.Type == wire.BGPType_Open {
				return r.pkt, &NotificationError{Code: 2} // OPEN message error, unspecific (RFC 4271 4.5)
			}
			return r.pkt, &NotificationError{Code: 5} // FSM error
		}
		if r.err != nil {
			return r.pkt, r.err
		}
		if r.pkt.Header.Type == wire.BGPType_Notification {
			n := r.pkt.Notification()
			return r.pkt, &NotificationError{Code: n.Code, Subcode: n.Subcode, Data: n.Data, FromPeer: true}
		}
		return r.pkt, nil
	}
}

// checkOpen validates the peer's OPEN (RFC 4271 6.2) and returns the
// negotiated hold time. wantAS 0 accepts any AS.
func checkOpen(o *wire.Open, wantAS, localHold uint16) (uint16, error) {
	if o.Version != 4 {
		return 0, &NotificationError{Code: 2, Subcode: 1, Data: []byte{0, 4}}
	}
	if wantAS != 0 && o.As != wantAS {
		return 0, &NotificationError{Code: 2, Subcode: 2}
	}
	if o.Id == 0 {
		return 0, &NotificationError{Code: 2, Subcode: 3} // bad BGP identifier
	}
	if o.Hold == 1 || o.Hold == 2 {
		return 0, &NotificationError{Code: 2, Subcode: 6}
	}
	return min(o.Hold, localHold), nil
}

// checkPeerID refuses a peer in our own AS that has our own BGP identifier: to the
// rest of the AS our routes would look like the peer's own (RFC 4271 6.2, RFC 6286
// 2.2). The same identifier with a different AS passes: each AS names its own
// speakers.
func checkPeerID(o *wire.Open, localAS uint16, routerID netip.Addr) error {
	if o.As == localAS && idAddr(o.Id) == routerID {
		return &NotificationError{Code: 2, Subcode: 3} // bad BGP identifier
	}
	return nil
}

// holdDuration is the wait for the OPEN's answer in OpenConfirm. Hold time 0
// has no timer; a long wait stands in for it there, and Established arms no
// hold timer at all (holdTimer).
func holdDuration(hold uint16) time.Duration {
	if hold == 0 {
		return 24 * time.Hour
	}
	return time.Duration(hold) * time.Second
}

// holdTimer arms the Established hold timer and the keepalive ticker (a third
// of the hold time). Hold time 0 arms neither: nil channels never fire.
// reset restarts the hold timer on each message received.
func holdTimer(hold uint16) (expired, keepalive <-chan time.Time, reset func(), stop func()) {
	if hold == 0 {
		return nil, nil, func() {}, func() {}
	}
	d := time.Duration(hold) * time.Second
	t := time.NewTimer(d)
	k := time.NewTicker(d / 3)
	return t.C, k.C, func() { t.Reset(d) }, func() { t.Stop(); k.Stop() }
}

func (s *Speaker) session(ctx context.Context, established *bool) error {
	d := net.Dialer{Timeout: s.dialTimeout, Control: s.cfg.Protection.control}
	if s.cfg.LocalAddr.IsValid() {
		d.LocalAddr = &net.TCPAddr{IP: s.cfg.LocalAddr.AsSlice()}
	}
	nc, err := d.DialContext(ctx, "tcp", s.cfg.Peer)
	if err != nil {
		return s.cfg.Protection.explain(err)
	}
	defer nc.Close()
	done := make(chan struct{})
	defer close(done) // before nc.Close (defers run last-in first-out)
	c := &conn{c: nc, log: s.log}
	s.log.Info("bgp connected", "peer", s.cfg.Peer, "local", nc.LocalAddr(), "protection", s.cfg.Protection.String())
	msgs := readLoop(nc, done)

	// OpenSent
	var gr *openGR
	if g := s.cfg.GracefulRestart; g.RestartTime > 0 {
		gr = &openGR{restartTime: g.RestartTime, restarting: s.restarted, families: Families,
			forwarding: g.Forwarding != nil && g.Forwarding.ForwardingPreserved()}
		s.log.Info("bgp graceful restart capability", "restart_time", g.RestartTime, "restarting", gr.restarting, "forwarding_preserved", gr.forwarding)
	}
	if err := c.send(encodeOpen(s.cfg.LocalAS, s.cfg.HoldTime, s.cfg.RouterID, Families, gr)); err != nil {
		return err
	}
	openWait := 4 * time.Minute
	if s.cfg.Protection.GTSMHops != 0 {
		// A router may answer the SYN with TTL 255 whatever its configuration and use
		// its own TTL only after that (FRR): the mismatch shows here, not in the dial.
		openWait = s.dialTimeout
	}
	p, err := c.next(ctx, msgs, openWait)
	if err != nil {
		return s.cfg.Protection.explainNoOpen(c.notify(err))
	}
	if p.Header.Type != wire.BGPType_Open {
		return c.notify(&NotificationError{Code: 5}) // FSM error
	}
	o := p.Open()
	s.log.Info("bgp open received", "version", o.Version, "as", o.As, "hold", o.Hold,
		"id", idAddr(o.Id), "capabilities", describeCapabilities(o.Options))
	hold, err := checkOpen(o, s.cfg.PeerAS, s.cfg.HoldTime)
	if err != nil {
		return c.notify(err)
	}
	if err := checkPeerID(o, s.cfg.LocalAS, s.cfg.RouterID); err != nil {
		return c.notify(err)
	}

	// OpenConfirm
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
	// Graceful restart holds when both sides advertised the capability; the
	// peer as a helper needs no family of its own.
	grNegotiated := gr != nil && gracefulRestartOf(o.Options).present
	// We offer every family, so the session carries the ones the peer offers.
	families := familiesOf(o.Options)
	s.log.Info("bgp established", "peer", s.cfg.Peer, "hold", hold, "graceful_restart", grNegotiated,
		"ipv4_unicast", families[IPv4Unicast], "ipv6_unicast", families[IPv6Unicast])
	*established = true
	s.restarted = false

	// Established. iBGP or eBGP follows the AS the peer sent: with PeerAS 0
	// (any) the configuration does not say.
	ibgp := o.As == s.cfg.LocalAS
	advertised := map[netip.Prefix]Route{}
	var eorSent familySet
	sync := func() error {
		want, notOffered, pending := s.wanted(families)
		updates, add, del, err := encodeDiff(advertised, want, s.cfg.LocalAS, ibgp)
		if err != nil {
			return err
		}
		for _, m := range updates {
			if err := c.send(m, nil); err != nil {
				return err
			}
		}
		if len(add)+len(del) > 0 {
			s.log.Info("bgp update sent", "announce", add, "withdraw", del)
		}
		advertised = want
		sent := make([]netip.Prefix, 0, len(want))
		for p := range want {
			sent = append(sent, p)
		}
		slices.SortFunc(sent, netip.Prefix.Compare)
		s.setStatus(func(st *Status) { st.Advertised, st.NotOffered = sent, notOffered })
		for _, f := range Families {
			if !families[f] || pending[f] || eorSent[f] {
				continue
			}
			// The family's initial update is complete (RFC 4724 2): a peer that
			// kept our routes from the last session drops the ones not announced
			// again.
			if err := c.send(encodeEndOfRIB(f)); err != nil {
				return err
			}
			eorSent[f] = true
			s.log.Info("bgp end-of-rib sent", "family", f.String())
		}
		if eorSent == families {
			s.setStatus(func(st *Status) { st.EndOfRIBSent = true })
		}
		return nil
	}
	select {
	case <-s.pathDown: // about the time before this session
	default:
	}
	s.setStatus(func(st *Status) { st.Established, st.Since, st.GracefulRestart = true, time.Now(), grNegotiated })
	if err := sync(); err != nil {
		return err
	}
	expired, keepalive, resetHold, stopTimers := holdTimer(hold)
	defer stopTimers()
	for {
		select {
		case <-ctx.Done():
			if grNegotiated && errors.Is(context.Cause(ctx), ErrRestart) {
				// No NOTIFICATION: the connection just closes, and the peer
				// keeps our routes as stale for the restart time.
				s.log.Info("bgp session closed for a restart; the peer keeps our routes for the restart time",
					"peer", s.cfg.Peer, "restart_time", s.cfg.GracefulRestart.RestartTime)
				return ctx.Err()
			}
			c.send(encodeNotification(6, 2, nil))
			return ctx.Err()
		case <-keepalive:
			if err := c.send(encodeKeepalive()); err != nil {
				return err
			}
		case <-expired:
			return c.notify(&NotificationError{Code: 4})
		case <-s.pathUp: // nothing to redial
		case reason := <-s.pathDown:
			return fmt.Errorf("%s: %w", reason, c.notify(&NotificationError{Code: 6, Subcode: 10}))
		case <-s.changed:
			if err := sync(); err != nil {
				return err
			}
		case r := <-msgs:
			var me *malformedError
			if errors.As(r.err, &me) {
				if me.Type != wire.BGPType_Update {
					return c.notify(&NotificationError{Code: 5}) // an OPEN in Established
				}
				resetHold()
				s.discardUpdate(me)
				continue
			}
			if r.err != nil {
				return c.notify(r.err)
			}
			resetHold()
			switch r.pkt.Header.Type {
			case wire.BGPType_Keepalive:
			case wire.BGPType_Update:
				logUpdate(s.log, r.pkt.Update())
			case wire.BGPType_Notification:
				n := r.pkt.Notification()
				return &NotificationError{Code: n.Code, Subcode: n.Subcode, Data: n.Data, FromPeer: true}
			default:
				return c.notify(&NotificationError{Code: 5})
			}
		}
	}
}

// maxPrefixesPerUpdate keeps an UPDATE well under the 4096-octet limit: an
// IPv4 prefix takes at most 5 octets, an IPv6 one 17, the attributes we send
// (without the NLRI in MP_REACH_NLRI) under 100.
var maxPrefixesPerUpdate = [numFamilies]int{IPv4Unicast: 500, IPv6Unicast: 200}

// encodeDiff builds the UPDATEs that move the peer from `have` to `want`:
// withdrawals for the prefixes no longer wanted, per family, and announcements,
// one group per distinct (next hop, MED), for the prefixes that are new or whose
// attributes changed (a new announcement replaces the old, RFC 4271 3.1). A
// next hop is of its prefixes' family, so a group is of one family too.
func encodeDiff(have, want map[netip.Prefix]Route, localAS uint16, ibgp bool) (msgs [][]byte, add, del []netip.Prefix, err error) {
	var delOf [numFamilies][]netip.Prefix
	for p := range have {
		if _, ok := want[p]; !ok {
			f, err := prefixFamily(p)
			if err != nil {
				return nil, nil, nil, err
			}
			del = append(del, p)
			delOf[f] = append(delOf[f], p)
		}
	}
	type group struct {
		family  Family
		nextHop netip.Addr
		med     uint32
	}
	groups := map[group][]netip.Prefix{}
	for p, r := range want {
		if old, ok := have[p]; ok && old == r {
			continue
		}
		f, err := prefixFamily(p)
		if err != nil {
			return nil, nil, nil, err
		}
		g := group{f, r.NextHop, r.MED}
		groups[g] = append(groups[g], p)
		add = append(add, p)
	}
	slices.SortFunc(del, netip.Prefix.Compare)
	slices.SortFunc(add, netip.Prefix.Compare)
	for _, f := range Families {
		slices.SortFunc(delOf[f], netip.Prefix.Compare)
		for chunk := range slices.Chunk(delOf[f], maxPrefixesPerUpdate[f]) {
			m, err := encodeWithdraw(f, chunk)
			if err != nil {
				return nil, nil, nil, err
			}
			msgs = append(msgs, m)
		}
	}
	keys := make([]group, 0, len(groups))
	for g := range groups {
		keys = append(keys, g)
	}
	slices.SortFunc(keys, func(a, b group) int {
		return cmp.Or(cmp.Compare(a.family, b.family), a.nextHop.Compare(b.nextHop), cmp.Compare(a.med, b.med))
	})
	for _, g := range keys {
		ps := groups[g]
		slices.SortFunc(ps, netip.Prefix.Compare)
		attrs := updateAttrs{localAS: localAS, ibgp: ibgp, nextHop: g.nextHop, med: g.med}
		for chunk := range slices.Chunk(ps, maxPrefixesPerUpdate[g.family]) {
			m, err := encodeAnnounce(g.family, chunk, attrs)
			if err != nil {
				return nil, nil, nil, err
			}
			msgs = append(msgs, m)
		}
	}
	return msgs, add, del, nil
}

func idAddr(id uint32) netip.Addr {
	return netip.AddrFrom4([4]byte{byte(id >> 24), byte(id >> 16), byte(id >> 8), byte(id)})
}

func describeCapabilities(opts []wire.BGPOption) []string {
	var out []string
	for i := range opts {
		caps := opts[i].Capabilities()
		if caps == nil {
			out = append(out, fmt.Sprintf("opt%d", opts[i].Type))
			continue
		}
		for j := range *caps {
			c := &(*caps)[j]
			if mp := c.MultiProtocol(); mp != nil {
				out = append(out, fmt.Sprintf("mp(afi=%d,safi=%d)", mp.Afi, mp.Safi))
			} else if g := c.GracefulRestart(); g != nil {
				out = append(out, fmt.Sprintf("gr(time=%d,r=%v,families=%d)", g.RestartTime(), g.RestartState(), len(g.Families)))
			} else {
				out = append(out, fmt.Sprintf("%v(len=%d)", c.Code, c.Len))
			}
		}
	}
	return out
}

// discardUpdate drops an UPDATE the generated reader refused and keeps the
// session. RFC 7606 would treat its routes as withdrawn or drop the bad
// attribute; the speaker uses no route from the peer, so either comes to
// the same as dropping the whole message, and unlike a session reset it keeps
// our announcements at the peer. The message is logged whole (RFC 7606
// section 6) at the 1st, 2nd, 4th, 8th, ... discard, so a peer that sends a
// table full of them cannot flood the log; Status counts every one.
func (s *Speaker) discardUpdate(me *malformedError) {
	var n uint64
	s.setStatus(func(st *Status) {
		st.UpdatesDiscarded++
		n = st.UpdatesDiscarded
		st.LastDiscard = me.Err.Error()
	})
	level := slog.LevelDebug
	if n&(n-1) == 0 {
		level = slog.LevelWarn
	}
	// The hex of the message is only worth building when the level is going to
	// be written: a discarded UPDATE is up to 4096 octets, 8 KB of text.
	if !s.log.Enabled(context.Background(), level) {
		return
	}
	s.log.Log(context.Background(), level, "bgp: unreadable UPDATE from the peer discarded, session kept",
		"peer", s.cfg.Peer, "discarded_total", n, "err", me.Err, "msg", hex.EncodeToString(me.Msg))
}

// logUpdate logs what the peer sent, by count only: routes from the peer are
// not used, and a router may send a large table.
func logUpdate(log *slog.Logger, u *wire.Update) {
	nlri, withdrawn := len(u.Nlri), len(u.WithdrawnRoutes.Data)
	for i := range u.PathAttr.Data {
		if mp := u.PathAttr.Data[i].MpReachNlri(); mp != nil {
			nlri += len(mp.Nlri)
		}
		if mp := u.PathAttr.Data[i].MpUnreachNlri(); mp != nil {
			withdrawn += len(mp.Withdrawn)
		}
	}
	log.Debug("bgp update received (ignored)", "nlri", nlri, "withdrawn", withdrawn, "attrs", len(u.PathAttr.Data))
}

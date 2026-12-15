package speaker

import (
	"cmp"
	"context"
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
	Peer     string // host:port of the peer; the speaker always dials
	LocalAS  uint16
	PeerAS   uint16
	RouterID netip.Addr
	HoldTime uint16 // proposed hold time in seconds; 0 means 90
	// RetryMin is the first wait before redialing after a session ends; it
	// doubles up to one minute. 0 means 5s.
	RetryMin time.Duration
	Logger   *slog.Logger
}

// Route is one route the speaker originates.
type Route struct {
	Prefix  netip.Prefix // IPv4; masked by SetRoutes
	NextHop netip.Addr   // IPv4 NEXT_HOP; need not be the speaker's own address (RFC 4271 5.1.3)
	MED     uint32       // MULTI_EXIT_DISC; the peer prefers the lower
}

// Speaker keeps one session to Config.Peer and makes the peer's view of our
// announcements match the set given to SetRoutes. When the session ends the
// peer drops every route it learned over it; that is how a stopped speaker
// withdraws.
type Speaker struct {
	cfg     Config
	log     *slog.Logger
	mu      sync.Mutex
	want    map[netip.Prefix]Route
	changed chan struct{}
	status  Status // under mu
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
	// LastError is why the last session ended or a dial failed ("" before
	// the first failure; kept while a later session is up).
	LastError string
}

// Status returns the session's current state.
func (s *Speaker) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.status
	st.Advertised = slices.Clone(st.Advertised)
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
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	return &Speaker{cfg: cfg, log: log, want: map[netip.Prefix]Route{}, changed: make(chan struct{}, 1)}
}

// SetRoutes replaces the set of routes to announce. A prefix given twice keeps
// the last route. A set with a route that is not IPv4 is refused as a whole.
func (s *Speaker) SetRoutes(routes []Route) error {
	want := make(map[netip.Prefix]Route, len(routes))
	for _, r := range routes {
		if !r.Prefix.IsValid() || !r.Prefix.Addr().Is4() {
			return fmt.Errorf("bgp: route prefix %v is not IPv4", r.Prefix)
		}
		if !r.NextHop.Is4() {
			return fmt.Errorf("bgp: route %v: next hop %v is not IPv4", r.Prefix, r.NextHop)
		}
		r.Prefix = r.Prefix.Masked()
		want[r.Prefix] = r
	}
	s.mu.Lock()
	s.want = want
	s.mu.Unlock()
	select {
	case s.changed <- struct{}{}:
	default:
	}
	return nil
}

func (s *Speaker) wanted() map[netip.Prefix]Route {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := make(map[netip.Prefix]Route, len(s.want))
	for p, r := range s.want {
		m[p] = r
	}
	return m
}

// validate refuses a configuration that could only produce an OPEN the peer
// must reject, before anything is dialed.
func (c *Config) validate() error {
	if !c.RouterID.Is4() || c.RouterID.IsUnspecified() {
		return fmt.Errorf("bgp: router id %v must be a non-zero IPv4 address", c.RouterID)
	}
	if c.LocalAS == 0 {
		return errors.New("bgp: local AS must be set")
	}
	if c.HoldTime == 1 || c.HoldTime == 2 {
		return fmt.Errorf("bgp: hold time %d: must be 0 or at least 3 (RFC 4271 4.2)", c.HoldTime)
	}
	return nil
}

// Run keeps a session up until ctx is done, reconnecting with backoff. When ctx
// is done it sends a Cease NOTIFICATION, so the peer drops our routes at once
// rather than at hold-timer expiry.
func (s *Speaker) Run(ctx context.Context) error {
	if err := s.cfg.validate(); err != nil {
		return err
	}
	backoff := s.cfg.RetryMin
	for {
		established := false
		err := s.session(ctx, &established)
		s.setStatus(func(st *Status) {
			st.Established, st.Since, st.Advertised = false, time.Time{}, nil
			if err != nil && ctx.Err() == nil {
				st.LastError = err.Error()
			}
		})
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if established {
			backoff = s.cfg.RetryMin // a session that came up starts the backoff over
		}
		s.log.Warn("bgp session ended", "peer", s.cfg.Peer, "err", err, "retry_in", backoff)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, 60*time.Second)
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

// readPacket reads one message. The generated reader rejects a wrong marker
// and an unknown message type itself (bgp.bgn), so either ends the session
// with a plain error; the peer gets no NOTIFICATION 1/1 or 1/3 for it.
func readPacket(r io.Reader) (wire.BGPPacket, error) {
	var p wire.BGPPacket
	err := p.Read(r)
	return p, err
}

// readLoop reads messages from nc into the returned channel until a read
// fails or done is closed. The session owner closes done, then nc, so the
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
			if err != nil {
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
	d := net.Dialer{Timeout: 10 * time.Second}
	nc, err := d.DialContext(ctx, "tcp", s.cfg.Peer)
	if err != nil {
		return err
	}
	defer nc.Close()
	done := make(chan struct{})
	defer close(done) // before nc.Close (defers run last-in first-out)
	c := &conn{c: nc, log: s.log}
	s.log.Info("bgp connected", "peer", s.cfg.Peer, "local", nc.LocalAddr())
	msgs := readLoop(nc, done)

	// OpenSent
	if err := c.send(encodeOpen(s.cfg.LocalAS, s.cfg.HoldTime, s.cfg.RouterID)); err != nil {
		return err
	}
	p, err := c.next(ctx, msgs, 4*time.Minute)
	if err != nil {
		return c.notify(err)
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
	s.log.Info("bgp established", "peer", s.cfg.Peer, "hold", hold)
	*established = true

	// Established. iBGP or eBGP follows the AS the peer sent: with PeerAS 0
	// (any) the configuration does not say.
	ibgp := o.As == s.cfg.LocalAS
	advertised := map[netip.Prefix]Route{}
	sync := func() error {
		want := s.wanted()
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
		s.setStatus(func(st *Status) { st.Advertised = sent })
		return nil
	}
	s.setStatus(func(st *Status) { st.Established, st.Since = true, time.Now() })
	if err := sync(); err != nil {
		return err
	}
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
		case <-s.changed:
			if err := sync(); err != nil {
				return err
			}
		case r := <-msgs:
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
// IPv4 prefix takes at most 5 octets, the attributes we send under 64.
const maxPrefixesPerUpdate = 500

// encodeDiff builds the UPDATEs that move the peer from `have` to `want`:
// withdrawals for the prefixes no longer wanted, and announcements, one group
// per distinct (next hop, MED), for the prefixes that are new or whose
// attributes changed (a new announcement replaces the old, RFC 4271 3.1).
func encodeDiff(have, want map[netip.Prefix]Route, localAS uint16, ibgp bool) (msgs [][]byte, add, del []netip.Prefix, err error) {
	for p := range have {
		if _, ok := want[p]; !ok {
			del = append(del, p)
		}
	}
	type group struct {
		nextHop netip.Addr
		med     uint32
	}
	groups := map[group][]netip.Prefix{}
	for p, r := range want {
		if old, ok := have[p]; ok && old == r {
			continue
		}
		g := group{r.NextHop, r.MED}
		groups[g] = append(groups[g], p)
		add = append(add, p)
	}
	slices.SortFunc(del, netip.Prefix.Compare)
	slices.SortFunc(add, netip.Prefix.Compare)
	for chunk := range slices.Chunk(del, maxPrefixesPerUpdate) {
		m, err := encodeUpdate(chunk, nil, updateAttrs{})
		if err != nil {
			return nil, nil, nil, err
		}
		msgs = append(msgs, m)
	}
	keys := make([]group, 0, len(groups))
	for g := range groups {
		keys = append(keys, g)
	}
	slices.SortFunc(keys, func(a, b group) int {
		if c := a.nextHop.Compare(b.nextHop); c != 0 {
			return c
		}
		return cmp.Compare(a.med, b.med)
	})
	for _, g := range keys {
		ps := groups[g]
		slices.SortFunc(ps, netip.Prefix.Compare)
		attrs := updateAttrs{localAS: localAS, ibgp: ibgp, nextHop: g.nextHop, med: g.med}
		for chunk := range slices.Chunk(ps, maxPrefixesPerUpdate) {
			m, err := encodeUpdate(nil, chunk, attrs)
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
			} else {
				out = append(out, fmt.Sprintf("%v(len=%d)", c.Code, c.Len))
			}
		}
	}
	return out
}

// logUpdate logs what the peer sent, by count only: routes from the peer are
// not used, and a router may send a large table.
func logUpdate(log *slog.Logger, u *wire.Update) {
	log.Debug("bgp update received (ignored)", "nlri", len(u.Nlri), "withdrawn", len(u.WithdrawnRoutes.Data), "attrs", len(u.PathAttr.Data))
}

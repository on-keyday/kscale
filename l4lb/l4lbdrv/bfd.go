package l4lbdrv

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"time"

	"github.com/cilium/ebpf"
)

// BFDSession is the BFD session (RFC 5880, RFC 5881 single hop) the XDP program
// answers (lb.c bfd_answer), so that the router notices within the detection time that
// this node no longer forwards. The zero value is "no session".
type BFDSession struct {
	Peer  netip.Addr // the router's IPv4 address
	Local netip.Addr // this node's IPv4 address on the bound interface
	// Interval is the least TX and RX interval; DetectMult is how many of them the
	// router waits for a packet. The router's own intervals, when longer, win.
	Interval   time.Duration
	DetectMult uint8
}

func (s BFDSession) enabled() bool { return s.Peer.IsValid() }

func (s BFDSession) check() error {
	if !s.enabled() {
		return nil
	}
	us := s.Interval.Microseconds()
	if !s.Peer.Is4() || !s.Local.Is4() || us <= 0 || us > int64(time.Minute/time.Microsecond) || s.DetectMult == 0 {
		return fmt.Errorf("bfd session %+v: want IPv4 addresses, an interval up to a minute and a detect multiplier", s)
	}
	return nil
}

// ErrNoBFD: the running balancer object predates BFD (or keeps it in maps of another
// layout), so nothing answers the router's BFD packets.
var ErrNoBFD = errors.New("the balancer object does not answer BFD")

const (
	bfdConfigMapName = "bfd_config_map"
	bfdStateMapName  = "bfd_state_map"
)

// lb.c BFD_MODE_*.
const (
	bfdModeOff       = 0
	bfdModeOn        = 1
	bfdModeAdminDown = 2
)

// lb.c BFD_* session states (RFC 5880 4.1).
const (
	bfdAdminDown = 0
	bfdUp        = 3
)

// bfdConfig is lb.c's struct bfd_config. Byte arrays are in network order.
type bfdConfig struct {
	PeerIP     [4]byte
	LocalIP    [4]byte
	MyDiscr    [4]byte
	IntervalUs uint32
	SrcPort    [2]byte
	DetectMult uint8
	Mode       uint8
}

// bfdState is lb.c's struct bfd_state.
type bfdState struct {
	LastRxNs, LastTxNs, DetectNs uint64
	State, Diag, RemoteState     uint32
	MyDiscr                      [4]byte
	SentTxUs, SentRxUs           uint32
	DetectRxUs                   uint32
	Poll                         uint32
	Downs, Discarded             uint32
}

const (
	bfdConfigSize = 20
	bfdStateSize  = 64
)

// standInBFDMaps adds unused BFD maps to a spec whose object predates them. It reports
// whether the driver must leave the maps alone: they are stand-ins, or the object's own
// in another layout.
func standInBFDMaps(spec *ebpf.CollectionSpec) (missing bool) {
	for name, size := range map[string]uint32{bfdConfigMapName: bfdConfigSize, bfdStateMapName: bfdStateSize} {
		if m, ok := spec.Maps[name]; ok {
			missing = missing || m.ValueSize != size || m.KeySize != 4
			continue
		}
		missing = true
		spec.Maps[name] = &ebpf.MapSpec{
			Name:       "bfd_standin", // kernel object names are at most 15 bytes
			Type:       ebpf.Array,
			KeySize:    4,
			ValueSize:  size,
			MaxEntries: 1,
		}
	}
	return missing
}

// next is the map content that makes the program run s after cur. The same peer and
// address keep their discriminator, so the session goes on, over a restart of the agent
// too. Without a session a running one is answered with AdminDown from then on: the
// router learns that BFD was turned off here and not that the path failed (RFC 5882 3.2;
// FRR 10.2 makes no difference between the two).
func (s BFDSession) next(cur bfdConfig) (bfdConfig, error) {
	if !s.enabled() {
		if cur.Mode == bfdModeOn {
			cur.Mode = bfdModeAdminDown
		}
		return cur, nil
	}
	n := bfdConfig{PeerIP: s.Peer.As4(), LocalIP: s.Local.As4(), MyDiscr: cur.MyDiscr,
		IntervalUs: uint32(s.Interval.Microseconds()), DetectMult: s.DetectMult, Mode: bfdModeOn}
	if cur.Mode == bfdModeOff || cur.PeerIP != n.PeerIP || cur.LocalIP != n.LocalIP || cur.MyDiscr == [4]byte{} {
		n.MyDiscr = [4]byte{}
		for n.MyDiscr == [4]byte{} || n.MyDiscr == cur.MyDiscr {
			if _, err := rand.Read(n.MyDiscr[:]); err != nil {
				return bfdConfig{}, err
			}
		}
	}
	// One port per session, 49152..65535 (RFC 5881 4).
	binary.BigEndian.PutUint16(n.SrcPort[:], 49152|binary.BigEndian.Uint16(n.MyDiscr[2:]))
	return n, nil
}

// syncBFD programs cfg.BFD. While nobody has said whether there is a session (nil: the
// agent just started) it leaves the pinned maps alone, and with them a session that the
// program of the previous agent answered.
func (lb *L4LB) syncBFD() error {
	s := lb.cfg.BFD
	if s == nil {
		return nil
	}
	if err := s.check(); err != nil {
		return err
	}
	if lb.bindings.bfdMissing {
		if s.enabled() {
			return ErrNoBFD
		}
		return nil
	}
	var cur bfdConfig
	if err := lb.bindings.BFDConfig.Lookup(uint32(0), &cur); err != nil {
		return fmt.Errorf("read the bfd session: %w", err)
	}
	n, err := s.next(cur)
	if err != nil {
		return fmt.Errorf("bfd discriminator: %w", err)
	}
	if n == cur {
		return nil
	}
	if err := lb.bindings.BFDConfig.Put(uint32(0), n); err != nil {
		return fmt.Errorf("program the bfd session: %w", err)
	}
	slog.Info("bfd session programmed", "peer", s.Peer, "local", s.Local, "interval", s.Interval, "detect_mult", s.DetectMult, "enabled", s.enabled())
	return nil
}

// UpdateBFD replaces the BFD session. ErrNoBFD: the object cannot run one.
func (lb *L4LB) UpdateBFD(s BFDSession) error {
	lb.cfg.BFD = &s
	return lb.syncBFD()
}

// BFDStatus is the BFD session as this node sees it.
type BFDStatus struct {
	// Up: the router and this node hear each other, and the last packet of the router
	// is no older than the detection time.
	Up bool
	// Expired: the session was up, and nothing came from the router for longer than the
	// detection time. (The program counts it in Downs when the next packet arrives.)
	Expired bool
	// AdminDown: the router turned the session off; that says nothing about the path.
	AdminDown bool
	// Detect is the detection time on this side.
	Detect time.Duration
	// Downs counts the times the session failed (AdminDown is no failure); it goes back
	// to 0 with a new session.
	Downs uint32
	// Discarded counts the packets from the router that were not taken: a TTL other
	// than 255 (it is not on this link), another session's discriminator, authentication.
	Discarded uint32
}

// BFDStatus reads the session the program keeps.
func (lb *L4LB) BFDStatus() (BFDStatus, error) {
	if lb.bindings.bfdMissing {
		return BFDStatus{}, ErrNoBFD
	}
	read := func() (BFDStatus, error) {
		// The clock first: a packet that arrives, or a pause of the agent, between the
		// two must not make the last packet look older.
		now := NowNanoseconds()
		var cfg bfdConfig
		if err := lb.bindings.BFDConfig.Lookup(uint32(0), &cfg); err != nil {
			return BFDStatus{}, fmt.Errorf("read the bfd session: %w", err)
		}
		var st bfdState
		if err := lb.bindings.BFDState.Lookup(uint32(0), &st); err != nil {
			return BFDStatus{}, fmt.Errorf("read the bfd state: %w", err)
		}
		return bfdStatus(cfg, st, now), nil
	}
	s, err := read()
	if err == nil && s.Expired {
		// The program does not write its state in one piece: look again.
		return read()
	}
	return s, err
}

func bfdStatus(cfg bfdConfig, st bfdState, now uint64) BFDStatus {
	if cfg.Mode != bfdModeOn || st.MyDiscr != cfg.MyDiscr {
		return BFDStatus{Discarded: st.Discarded} // no packet taken in this session yet
	}
	expired := now > st.LastRxNs && now-st.LastRxNs > st.DetectNs
	return BFDStatus{
		Up:        st.State == bfdUp && !expired,
		Expired:   st.State == bfdUp && expired,
		AdminDown: st.RemoteState == bfdAdminDown,
		Detect:    time.Duration(st.DetectNs),
		Downs:     st.Downs,
		Discarded: st.Discarded,
	}
}

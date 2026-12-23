package reqlog

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/on-keyday/kscale/popcache/reqlog/quicwire"
)

// QUICInitial is what a client's QUIC Initial packets said before any
// connection: the facts that tell probing tools apart (version, connection ID
// lengths, transport parameters), read from the datagrams themselves
// (ConnTracker.QUICDatagram), so a client the QUIC stack refused before making
// a connection — an unsupported version, an Initial too short, transport
// parameters it rejected — is still described. Everything here is what the
// client sent: attacker-controlled.
type QUICInitial struct {
	Version uint32 `json:"version"` // as sent: 0x00000001 = v1, 0x6b3343cf = v2, 0x?a?a?a?a = greasing
	DCID    []byte `json:"dcid"`    // the client's first destination connection ID (it derives the Initial keys)
	SCID    []byte `json:"scid"`
	// TokenLen is the Initial's token length (a token from an earlier connection
	// or a Retry); nil when the version is not one whose Initial can be read.
	TokenLen    *int `json:"token_len,omitempty"`
	DatagramLen int  `json:"datagram_len"` // the UDP payload of the first Initial
	Packets     int  `json:"packets"`      // the client's long-header datagrams of this attempt
	// Frames: the frame types found in the decrypted Initials, in the order they
	// first appeared (0x00 padding, 0x01 ping, 0x02/0x03 ack, 0x06 crypto, ...).
	Frames []uint64 `json:"frames,omitempty"`
	// TransportParams: the ClientHello's quic_transport_parameters, as sent: ids,
	// raw values (hex) and order, duplicates and unknown ids included.
	TransportParams []TransportParam `json:"transport_params,omitempty"`
	// TPFingerprint groups clients by their transport parameters: a hash of the
	// ids (sorted; reserved "greasing" ids counted as one) and the values of the
	// numeric limits RFC 9000 defines, which a client implementation sets the
	// same way on every connection. Empty when no parameters were read.
	TPFingerprint string `json:"tp_fingerprint,omitempty"`
	// Err says what could not be read, and why: the Initial did not decrypt, the
	// ClientHello did not complete, the parameters were malformed at some byte.
	Err string `json:"err,omitempty"`
	// Retry: the server asked the client to prove its address first (a Retry
	// packet). What follows it is counted here too, not as another attempt.
	Retry bool `json:"retry,omitempty"`
	// Connection: whether the QUIC stack made a connection of it. false = it was
	// refused before (version negotiation, too short, ...), and this is its only
	// record.
	Connection bool `json:"connection"`
}

// TransportParam is one transport parameter as the client sent it.
type TransportParam struct {
	ID    uint64 `json:"id"`
	Value string `json:"value"` // hex
}

const (
	quicVersion1 = 0x00000001
	quicVersion2 = 0x6b3343cf

	// quicAttemptsMax bounds the attempts no connection owns (a flood of
	// Initials from spoofed sources must not grow the table); past it new ones
	// are not read.
	quicAttemptsMax = 4096
	// quicAttemptsPerSource bounds the attempts from one address and port (a
	// tool may run many connections over one socket), and with it the records
	// one source can cause per quicAttemptWait.
	quicAttemptsPerSource = 32
	// quicPacketsRead: Initials decrypted per attempt (a ClientHello spans one or
	// two; retransmissions add nothing new). quicCryptoMax: CRYPTO bytes kept.
	quicPacketsRead = 6
	quicCryptoMax   = 8192
	quicParamsMax   = 64

	quicMinInitialDatagram = 1200 // RFC 9000 section 14.1
	quicMinDCID            = 8    // RFC 9000 section 7.2
)

// quicAttemptWait: an attempt no connection took within this long is written as
// its own record (a variable for the tests).
var quicAttemptWait = 10 * time.Second

var (
	// RFC 9001 section 5.2 and RFC 9369 section 3.3.1.
	quicSaltV1 = mustHex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
	quicSaltV2 = mustHex("0dede3def700a6db819381be6e269dcbf9bd2ed9")
)

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// quicAttempt is one client connection attempt's Initials: from one address,
// under one first destination connection ID. It lives until quicAttemptWait
// passes (then, unless a connection took it, it is written as its own record)
// or, once a connection took it, until quicAttemptWait after that connection's
// record was written (so the client's late retransmissions still find it).
type quicAttempt struct {
	start  time.Time
	key    string // remote address
	remote net.Addr

	mu       sync.Mutex
	info     QUICInitial
	last     time.Time
	opener   *initialOpener // nil: not a version whose Initial can be read
	retried  *initialOpener // the Initials after a Retry have keys of their own
	read     int            // Initials decrypted
	crypto   []cryptoSegment
	helloOK  bool // the ClientHello was complete and parsed
	attached bool // a connection record owns it
	closed   bool // written as its own record, or its connection's record was written
}

type cryptoSegment struct {
	off  uint64
	data []byte
}

// QUICDatagram looks at one UDP datagram the HTTP/3 socket received, before the
// QUIC stack does (popcache calls it from its packet conn's ReadBatch): a client
// long-header packet opens or adds to an attempt. It copies what it keeps; b is
// not held. It writes nothing itself (records are written from timers), and a
// short-header packet (an established connection) returns at once.
func (t *ConnTracker) QUICDatagram(remote net.Addr, b []byte) {
	if t == nil || remote == nil || len(b) == 0 || b[0]&0x80 == 0 {
		return
	}
	now := time.Now()
	key := addrKey(remote)
	t.quicMu.Lock()
	attempts := slices.Clone(t.quic[key])
	t.quicMu.Unlock()

	var h quicwire.LongHeader
	rest, err := h.Decode(b)
	if err != nil {
		for _, a := range attempts {
			a.mu.Lock()
			cut := a.info.Err == errHeaderCut
			if cut {
				a.info.Packets++
				a.last = now
			}
			a.mu.Unlock()
			if cut {
				return
			}
		}
		info := QUICInitial{DatagramLen: len(b), Packets: 1, Err: errHeaderCut}
		if len(b) >= 5 {
			info.Version = uint32(b[1])<<24 | uint32(b[2])<<16 | uint32(b[3])<<8 | uint32(b[4])
		}
		t.newQUICAttempt(key, remote, now, info, false, nil, nil)
		return
	}
	initial := isInitial(h.Version, h.FirstByte)
	known := h.Version == quicVersion1 || h.Version == quicVersion2
	if known && !initial {
		return // Handshake / 0-RTT: nothing the Initial did not tell
	}
	var match *quicAttempt
	for _, a := range attempts {
		a.mu.Lock()
		same := a.info.Version == h.Version && bytes.Equal(a.info.DCID, h.Dcid)
		a.mu.Unlock()
		if same {
			match = a
			break
		}
	}
	var plain []byte
	if match == nil && initial {
		// The client may switch to the server's connection ID; the Initial keys
		// stay those of its first one, so one that opens is the same attempt.
		for _, a := range attempts {
			a.mu.Lock()
			openers := []*initialOpener{a.opener, a.retried}
			sameVersion := a.info.Version == h.Version
			a.mu.Unlock()
			if !sameVersion {
				continue
			}
			for _, o := range openers {
				if o == nil {
					continue
				}
				if p, ok := o.open(b, rest); ok {
					match, plain = a, p
					break
				}
			}
			if match != nil {
				break
			}
		}
	}
	if match == nil && initial {
		match, plain = afterRetry(attempts, &h, b, rest)
	}
	if match != nil {
		match.mu.Lock()
		match.info.Packets++
		match.last = now
		if initial {
			match.readInitialLocked(b, rest, plain)
		}
		match.mu.Unlock()
		return
	}
	info := QUICInitial{
		Version: h.Version, DCID: slices.Clone(h.Dcid), SCID: slices.Clone(h.Scid),
		DatagramLen: len(b), Packets: 1,
	}
	t.newQUICAttempt(key, remote, now, info, initial, b, rest)
}

// QUICRetry: the server answers the Initial just received from remote with a Retry.
func (t *ConnTracker) QUICRetry(remote net.Addr) {
	if t == nil {
		return
	}
	t.quicMu.Lock()
	defer t.quicMu.Unlock()
	for _, a := range t.quic[addrKey(remote)] {
		a.mu.Lock()
		if !a.attached && !a.closed {
			a.info.Retry = true
		}
		a.mu.Unlock()
	}
}

// afterRetry finds the attempt that an Initial continues after a Retry, and
// decrypts it: it brings a token, and the client kept its connection ID but
// addresses the one the Retry gave it, which its keys now come from (RFC 9000
// section 17.2.5.2, RFC 9001 section 5.2).
func afterRetry(attempts []*quicAttempt, h *quicwire.LongHeader, b, rest []byte) (*quicAttempt, []byte) {
	var f quicwire.InitialFields
	if _, err := f.Decode(rest); err != nil || f.TokenLen.Value() == 0 {
		return nil, nil
	}
	for _, a := range attempts {
		a.mu.Lock()
		same := a.info.Retry && a.retried == nil && a.info.Version == h.Version && bytes.Equal(a.info.SCID, h.Scid)
		a.mu.Unlock()
		if !same {
			continue
		}
		o, ok := newInitialOpener(h.Version, h.Dcid)
		if !ok {
			return nil, nil
		}
		plain, ok := o.open(b, rest)
		if !ok {
			return nil, nil
		}
		a.mu.Lock()
		a.retried = o
		a.mu.Unlock()
		return a, plain
	}
	return nil, nil
}

const errHeaderCut = "long header cut short"

func isInitial(version uint32, firstByte uint8) bool {
	typ := (firstByte & 0x30) >> 4
	switch version {
	case quicVersion1:
		return typ == 0
	case quicVersion2:
		return typ == 1 // RFC 9369 section 3.2
	}
	return false
}

// newQUICAttempt opens an attempt and, for an Initial, reads it (b, rest: the
// datagram and what follows its long header). Past quicAttemptsMax attempts no
// connection owns, or quicAttemptsPerSource from one address, it does nothing:
// a flood is neither read nor written.
func (t *ConnTracker) newQUICAttempt(key string, remote net.Addr, now time.Time, info QUICInitial, initial bool, b, rest []byte) {
	t.quicMu.Lock()
	full := t.quicOpen >= quicAttemptsMax || len(t.quic[key]) >= quicAttemptsPerSource
	t.quicMu.Unlock()
	if full {
		return
	}
	a := &quicAttempt{start: now, last: now, key: key, remote: remote, info: info}
	if initial {
		if o, ok := newInitialOpener(info.Version, info.DCID); ok {
			a.opener = o
			a.readInitialLocked(b, rest, nil) // not yet shared: no lock needed
		}
	}
	t.quicMu.Lock()
	if t.quicOpen >= quicAttemptsMax || len(t.quic[key]) >= quicAttemptsPerSource {
		t.quicMu.Unlock()
		return
	}
	t.quic[key] = append(t.quic[key], a)
	t.quicOpen++
	t.quicMu.Unlock()
	time.AfterFunc(quicAttemptWait, func() { t.expireQUICAttempt(a) })
}

// removeLocked drops a from the table; t.quicMu is held.
func (t *ConnTracker) removeLocked(a *quicAttempt) {
	list := slices.DeleteFunc(slices.Clone(t.quic[a.key]), func(x *quicAttempt) bool { return x == a })
	if len(list) == 0 {
		delete(t.quic, a.key)
	} else {
		t.quic[a.key] = list
	}
}

// expireQUICAttempt: quicAttemptWait passed. An attempt no connection took is
// dropped and written as its own record; one a connection took stays until that
// record is written (releaseQUIC).
func (t *ConnTracker) expireQUICAttempt(a *quicAttempt) {
	t.quicMu.Lock()
	a.mu.Lock()
	if a.attached || a.closed {
		a.mu.Unlock()
		t.quicMu.Unlock()
		return
	}
	a.closed = true
	a.mu.Unlock()
	t.removeLocked(a)
	t.quicOpen--
	t.quicMu.Unlock()
	t.writeQUICAttempt(a)
}

// attachQUIC gives the connection record e its client's Initial facts: the
// attempt from e's address whose first destination connection ID is odcid (the
// one quic-go traces the connection by). If there is none, the client's first
// Initial was not kept (the table was full) and the one after a Retry may have
// been: that one brings a token and is addressed to the Retry's connection ID.
func (t *ConnTracker) attachQUIC(e *connEntry, odcid []byte) {
	var found *quicAttempt
	take := func(afterRetry bool) {
		for _, a := range t.quic[addrKey(e.remote)] {
			a.mu.Lock()
			is := bytes.Equal(a.info.DCID, odcid)
			if afterRetry {
				is = a.info.TokenLen != nil && *a.info.TokenLen > 0
			}
			if is && !a.attached && !a.closed {
				a.attached = true
				a.info.Retry = a.info.Retry || afterRetry
				found = a
			}
			a.mu.Unlock()
			if found != nil {
				t.quicOpen--
				return
			}
		}
	}
	t.quicMu.Lock()
	if take(false); found == nil {
		take(true)
	}
	t.quicMu.Unlock()
	if found != nil {
		e.mu.Lock()
		e.quicInit = found
		e.mu.Unlock()
	}
}

// snapshot returns the attempt's facts so far.
func (a *quicAttempt) snapshot(connection bool) *QUICInitial {
	a.mu.Lock()
	defer a.mu.Unlock()
	info := a.info
	info.Connection = connection
	info.DCID, info.SCID = slices.Clone(info.DCID), slices.Clone(info.SCID)
	info.Frames = slices.Clone(info.Frames)
	info.TransportParams = slices.Clone(info.TransportParams)
	if info.Err == "" && a.opener != nil && !a.helloOK {
		info.Err = "ClientHello incomplete"
	}
	return &info
}

// releaseQUIC: the connection's record is written. Its attempt stays in the
// table for quicAttemptWait more, read no further, so the client's late
// retransmissions are taken as its own and not as a new attempt.
func (t *ConnTracker) releaseQUIC(a *quicAttempt) {
	a.mu.Lock()
	a.closed = true
	a.crypto = nil
	a.mu.Unlock()
	time.AfterFunc(quicAttemptWait, func() {
		t.quicMu.Lock()
		t.removeLocked(a)
		t.quicMu.Unlock()
	})
}

// writeQUICAttempt writes an attempt no connection took as a connection record
// that never got a connection: TLS inside QUIC, the handshake never started.
func (t *ConnTracker) writeQUICAttempt(a *quicAttempt) {
	info := a.snapshot(false)
	a.mu.Lock()
	dur := a.last.Sub(a.start)
	a.mu.Unlock()
	rec := Record{
		Kind:       KindConn,
		ID:         fmt.Sprintf("%s-%d-c%d", t.node, t.boot, t.seq.Add(1)),
		TS:         a.start.UTC(),
		Node:       t.node,
		Proto:      "quic",
		DurationMs: float64(dur.Microseconds()) / 1000,
		Conn: &ConnInfo{
			Transport: "quic", TLS: true, HandshakeErr: "no QUIC connection: " + refusedWhy(info),
			QUIC: info,
		},
		Headers: map[string][]string{},
	}
	if ap, err := netip.ParseAddrPort(a.remote.String()); err == nil {
		rec.SrcIP, rec.SrcPort = ap.Addr().Unmap().String(), int(ap.Port())
	} else {
		rec.SrcIP = a.remote.String()
	}
	t.sink.Write(rec)
}

// refusedWhy is the likely reason the QUIC stack made no connection, from what
// the Initial showed.
func refusedWhy(q *QUICInitial) string {
	switch {
	case q.Err == errHeaderCut:
		return q.Err
	case q.Version != quicVersion1 && q.Version != quicVersion2:
		return fmt.Sprintf("version 0x%08x is not one the server speaks", q.Version)
	case q.DatagramLen < quicMinInitialDatagram:
		return fmt.Sprintf("Initial datagram of %d bytes, under %d", q.DatagramLen, quicMinInitialDatagram)
	case len(q.DCID) < quicMinDCID:
		return fmt.Sprintf("destination connection ID of %d bytes, under %d", len(q.DCID), quicMinDCID)
	case q.Retry:
		return "Retry sent, the client did not come back with its token"
	case q.Err != "":
		return q.Err
	}
	return "the server made no connection of the Initial"
}

// --- reading the Initial (RFC 9001 section 5) ---

type initialOpener struct {
	aead cipher.AEAD
	iv   []byte
	hp   cipher.Block
}

// newInitialOpener derives the client's Initial keys from its first destination
// connection ID (RFC 9001 section 5.2; version 2: RFC 9369 section 3.3).
func newInitialOpener(version uint32, dcid []byte) (*initialOpener, bool) {
	salt, prefix := quicSaltV1, "quic "
	if version == quicVersion2 {
		salt, prefix = quicSaltV2, "quicv2 "
	}
	initial, err := hkdf.Extract(sha256.New, dcid, salt)
	if err != nil {
		return nil, false
	}
	client, err := hkdfExpandLabel(sha256.New, initial, "client in", 32)
	if err != nil {
		return nil, false
	}
	key, err1 := hkdfExpandLabel(sha256.New, client, prefix+"key", 16)
	iv, err2 := hkdfExpandLabel(sha256.New, client, prefix+"iv", 12)
	hpKey, err3 := hkdfExpandLabel(sha256.New, client, prefix+"hp", 16)
	if err1 != nil || err2 != nil || err3 != nil {
		return nil, false
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, false
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, false
	}
	hp, err := aes.NewCipher(hpKey)
	if err != nil {
		return nil, false
	}
	return &initialOpener{aead: aead, iv: iv, hp: hp}, true
}

// open removes header protection from the Initial packet at the start of b
// (afterHeader: b past the long header) and decrypts its payload. b is not
// modified.
func (o *initialOpener) open(b, afterHeader []byte) ([]byte, bool) {
	var f quicwire.InitialFields
	afterFields, err := f.Decode(afterHeader)
	if err != nil {
		return nil, false
	}
	pnOff := len(b) - len(afterFields)
	length := f.Length.Value()
	if length > uint64(len(afterFields)) || length < 4+16 {
		return nil, false
	}
	end := pnOff + int(length)
	pkt := slices.Clone(b[:end])
	var mask [16]byte
	o.hp.Encrypt(mask[:], pkt[pnOff+4:pnOff+4+16])
	pkt[0] ^= mask[0] & 0x0f
	pnLen := int(pkt[0]&0x03) + 1
	var pn uint64
	for i := 0; i < pnLen; i++ {
		pkt[pnOff+i] ^= mask[1+i]
		pn = pn<<8 | uint64(pkt[pnOff+i])
	}
	plain, err := o.aead.Open(nil, xorSeq(o.iv, pn), pkt[pnOff+pnLen:], pkt[:pnOff+pnLen])
	if err != nil {
		return nil, false
	}
	return plain, true
}

// readInitialLocked decrypts one client Initial of the attempt (plain: already
// decrypted, or nil) and takes in its frames. a.mu is held (or a not yet shared).
func (a *quicAttempt) readInitialLocked(b, afterHeader, plain []byte) {
	if a.opener == nil || a.closed || a.helloOK || a.read >= quicPacketsRead {
		return
	}
	if a.info.TokenLen == nil {
		var f quicwire.InitialFields
		if _, err := f.Decode(afterHeader); err == nil {
			n := int(f.TokenLen.Value())
			a.info.TokenLen = &n
		}
	}
	ok := plain != nil
	if !ok {
		plain, ok = a.opener.open(b, afterHeader)
	}
	if !ok {
		if a.read == 0 && a.info.Err == "" {
			a.info.Err = "Initial did not decrypt"
		}
		return
	}
	if a.info.Err == "Initial did not decrypt" {
		a.info.Err = ""
	}
	a.read++
	a.readFrames(plain)
	a.tryHello()
}

// readFrames walks the frames an Initial may carry (RFC 9000 section 17.2.2:
// PADDING, PING, ACK, CRYPTO, CONNECTION_CLOSE), keeping the CRYPTO data.
func (a *quicAttempt) readFrames(p []byte) {
	for len(p) > 0 {
		var typ quicwire.Varint
		rest, err := typ.Decode(p)
		if err != nil {
			return
		}
		ft := typ.Value()
		if !slices.Contains(a.info.Frames, ft) && len(a.info.Frames) < 16 {
			a.info.Frames = append(a.info.Frames, ft)
		}
		switch ft {
		case 0x00, 0x01: // PADDING, PING
		case 0x02, 0x03: // ACK
			var ack quicwire.AckFrame
			if rest, err = ack.Decode(rest); err != nil {
				return
			}
			if ft == 0x03 {
				var ecn quicwire.EcnCounts
				if rest, err = ecn.Decode(rest); err != nil {
					return
				}
			}
		case 0x06: // CRYPTO
			var cf quicwire.CryptoFrame
			if rest, err = cf.Decode(rest); err != nil {
				return
			}
			a.addCrypto(cf.Offset.Value(), cf.Data)
		default: // CONNECTION_CLOSE, or a frame an Initial may not carry
			return
		}
		p = rest
	}
}

func (a *quicAttempt) addCrypto(off uint64, data []byte) {
	if off >= quicCryptoMax || len(data) == 0 {
		return
	}
	if room := quicCryptoMax - off; uint64(len(data)) > room {
		data = data[:room]
	}
	kept := 0
	for _, s := range a.crypto {
		kept += len(s.data)
	}
	if kept+len(data) > 2*quicCryptoMax {
		return // retransmitted data piling up
	}
	a.crypto = append(a.crypto, cryptoSegment{off: off, data: slices.Clone(data)})
}

// contiguous returns the CRYPTO stream from offset 0 as far as it is complete.
func (a *quicAttempt) contiguous() []byte {
	segs := slices.Clone(a.crypto)
	slices.SortFunc(segs, func(x, y cryptoSegment) int { return int(x.off) - int(y.off) })
	var out []byte
	for _, s := range segs {
		if s.off > uint64(len(out)) {
			break
		}
		if end := s.off + uint64(len(s.data)); end > uint64(len(out)) {
			out = append(out, s.data[uint64(len(out))-s.off:]...)
		}
	}
	return out
}

// tryHello parses the ClientHello once the CRYPTO stream holds all of it.
func (a *quicAttempt) tryHello() {
	stream := a.contiguous()
	var hh quicwire.HandshakeHeader
	body, err := hh.Decode(stream)
	if err != nil {
		return
	}
	if hh.MsgType() != 1 {
		a.helloOK = true
		a.info.Err = fmt.Sprintf("CRYPTO data starts with handshake message %d, not a ClientHello", hh.MsgType())
		return
	}
	n := int(hh.Length())
	if len(body) < n {
		if 4+n > quicCryptoMax {
			a.helloOK = true
			a.info.Err = fmt.Sprintf("ClientHello of %d bytes, more than is read", n)
		}
		return
	}
	a.helloOK = true
	a.crypto = nil
	var ch quicwire.ClientHelloBody
	if _, err := ch.Decode(body[:n]); err != nil {
		a.info.Err = "ClientHello malformed"
		return
	}
	exts := ch.Extensions
	found := false
	for len(exts) > 0 {
		var ext quicwire.TLSExtension
		rest, err := ext.Decode(exts)
		if err != nil {
			a.info.Err = "ClientHello extensions malformed"
			return
		}
		// quic_transport_parameters, RFC 9001 section 8.2.
		if ext.ExtType == 0x39 && !found {
			found = true
			a.info.TransportParams, a.info.Err = parseTransportParams(ext.Data)
			a.info.TPFingerprint = tpFingerprint(a.info.TransportParams)
		}
		exts = rest
	}
	if !found {
		a.info.Err = "no quic_transport_parameters extension"
	}
}

// parseTransportParams reads the parameters one by one, so a malformed one
// leaves those before it and says where it broke.
func parseTransportParams(d []byte) ([]TransportParam, string) {
	total := len(d)
	var out []TransportParam
	for len(d) > 0 {
		if len(out) == quicParamsMax {
			return out, fmt.Sprintf("more than %d transport parameters; the rest (%d bytes) not read", quicParamsMax, len(d))
		}
		var tp quicwire.TransportParameter
		rest, err := tp.Decode(d)
		if err != nil {
			return out, fmt.Sprintf("transport parameters malformed at byte %d of %d", total-len(d), total)
		}
		out = append(out, TransportParam{ID: tp.Id.Value(), Value: hex.EncodeToString(tp.Value)})
		d = rest
	}
	return out, ""
}

// tpFingerprintValues: the parameters whose values are a client's settings
// (RFC 9000 section 18.2), not per connection like its connection IDs.
var tpFingerprintValues = map[uint64]bool{
	0x01: true, 0x03: true, 0x04: true, 0x05: true, 0x06: true, 0x07: true,
	0x08: true, 0x09: true, 0x0a: true, 0x0b: true, 0x0c: true, 0x0e: true,
}

func tpFingerprint(ps []TransportParam) string {
	if len(ps) == 0 {
		return ""
	}
	var parts []string
	grease := false
	for _, p := range ps {
		if p.ID >= 27 && (p.ID-27)%31 == 0 { // reserved, RFC 9000 section 18.1
			grease = true
			continue
		}
		s := fmt.Sprintf("%x", p.ID)
		if tpFingerprintValues[p.ID] {
			s += "=" + p.Value
		}
		parts = append(parts, s)
	}
	slices.Sort(parts)
	if grease {
		parts = append(parts, "grease")
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, ",")))
	return hex.EncodeToString(sum[:8])
}

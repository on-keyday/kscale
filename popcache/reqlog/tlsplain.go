package reqlog

// Decrypting what the client sent inside TLS, for the connection record
// (ConnInfo.TLSFirstBytes): a probe that is not HTTP sent after a completed
// handshake never reaches a handler, and the raw first bytes are ciphertext.
//
// The TLS stack hands each connection's secrets to tls.Config.KeyLogWriter. The
// tracker's keyLog keeps them in memory only (never on disk), keyed by client
// random, until the connection's record is written; then the captured raw client
// bytes (and the server's ServerHello random, for TLS 1.2) are enough to open the
// client's records. Only logging depends on this: the connection itself is served
// exactly as before.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"hash"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	recordHandshake        = 0x16
	recordChangeCipherSpec = 0x14
	recordAlert            = 0x15
	recordApplicationData  = 0x17

	handshakeClientHello = 1
	handshakeServerHello = 2
	handshakeFinished    = 20

	extensionSessionTicket = 35
)

// keyLogTTL / keyLogSweepAt: secrets whose connection never took them (it should
// not happen; this bounds it if it does) are dropped after keyLogTTL, checked when
// the map grows past keyLogSweepAt.
const (
	keyLogTTL     = 10 * time.Minute
	keyLogSweepAt = 4096
)

type tlsSecrets struct {
	added           time.Time
	clientHandshake []byte // TLS 1.3 CLIENT_HANDSHAKE_TRAFFIC_SECRET
	clientTraffic   []byte // TLS 1.3 CLIENT_TRAFFIC_SECRET_0
	master          []byte // TLS 1.2 CLIENT_RANDOM (the master secret)
}

// keyLog is an io.Writer for tls.Config.KeyLogWriter (NSS key log lines). It also
// holds TLS 1.2 master secrets of resumed sessions by ticket (Go logs a TLS 1.2
// master secret only on a full handshake; see SetupTLS).
type keyLog struct {
	mu      sync.Mutex
	m       map[[32]byte]*tlsSecrets
	tickets map[[32]byte]*tlsSecrets // by sha256 of the session ticket
}

func newKeyLog() *keyLog {
	return &keyLog{m: map[[32]byte]*tlsSecrets{}, tickets: map[[32]byte]*tlsSecrets{}}
}

func (k *keyLog) Write(p []byte) (int, error) {
	for _, line := range strings.Split(string(p), "\n") {
		f := strings.Fields(line)
		if len(f) != 3 {
			continue
		}
		cr, err := hex.DecodeString(f[1])
		if err != nil || len(cr) != 32 {
			continue
		}
		secret, err := hex.DecodeString(f[2])
		if err != nil {
			continue
		}
		key := [32]byte(cr)
		k.mu.Lock()
		s := k.m[key]
		if s == nil {
			if len(k.m) >= keyLogSweepAt {
				k.sweepLocked()
			}
			s = &tlsSecrets{added: time.Now()}
			k.m[key] = s
		}
		switch f[0] {
		case "CLIENT_HANDSHAKE_TRAFFIC_SECRET":
			s.clientHandshake = secret
		case "CLIENT_TRAFFIC_SECRET_0":
			s.clientTraffic = secret
		case "CLIENT_RANDOM":
			s.master = secret
		}
		k.mu.Unlock()
	}
	return len(p), nil
}

func (k *keyLog) sweepLocked() {
	for _, m := range []map[[32]byte]*tlsSecrets{k.m, k.tickets} {
		for key, s := range m {
			if time.Since(s.added) > keyLogTTL {
				delete(m, key)
			}
		}
	}
}

// putTicket keeps a resumed TLS 1.2 session's master secret by its ticket. A
// ticket can be resumed more than once, so it stays until keyLogTTL.
func (k *keyLog) putTicket(ticket, master []byte) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if len(k.tickets) >= keyLogSweepAt {
		k.sweepLocked()
	}
	k.tickets[sha256.Sum256(ticket)] = &tlsSecrets{added: time.Now(), master: master}
}

func (k *keyLog) ticketSecrets(ticket []byte) *tlsSecrets {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.tickets[sha256.Sum256(ticket)]
}

// take removes and returns the secrets logged for clientRandom.
func (k *keyLog) take(clientRandom [32]byte) *tlsSecrets {
	k.mu.Lock()
	defer k.mu.Unlock()
	s := k.m[clientRandom]
	delete(k.m, clientRandom)
	return s
}

func (k *keyLog) len() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return len(k.m)
}

// SetupTLS lets connection records on conf's listener carry the plaintext the
// client sent: conf's KeyLogWriter hands each connection's secrets to the tracker
// (memory only, dropped when the connection's record is written), and its
// UnwrapSession — the default ticket decryption, unchanged — also keeps the master
// secret of a resumed TLS 1.2 session, which Go does not log. Call it on the config
// the listener uses, before serving.
func (t *ConnTracker) SetupTLS(conf *tls.Config) {
	conf.KeyLogWriter = t.keys
	conf.UnwrapSession = func(identity []byte, cs tls.ConnectionState) (*tls.SessionState, error) {
		ss, err := conf.DecryptTicket(identity, cs)
		if ss != nil && err == nil {
			if b, berr := ss.Bytes(); berr == nil {
				if master, ok := sessionMasterTLS12(b); ok {
					t.keys.putTicket(identity, master)
				}
			}
		}
		return ss, err
	}
}

// sessionMasterTLS12 reads the master secret of a TLS 1.2 server session from
// tls.SessionState.Bytes: version(2) type(1) cipher_suite(2) created_at(8)
// secret<1..255> lead the encoding (documented on tls.SessionState, extended only
// at the end).
func sessionMasterTLS12(b []byte) ([]byte, bool) {
	if len(b) < 14 || binary.BigEndian.Uint16(b) != tls.VersionTLS12 || b[2] != 1 {
		return nil, false
	}
	n := int(b[13])
	if n != 48 || len(b) < 14+n {
		return nil, false
	}
	return append([]byte(nil), b[14:14+n]...), true
}

// clientHelloExtension returns the data of extension typ in the ClientHello that
// opens raw (whose handshake message may span several records).
func clientHelloExtension(raw []byte, typ uint16) ([]byte, bool) {
	var msg []byte
	for _, r := range tlsRecords(raw) {
		if r.typ != recordHandshake {
			break
		}
		msg = append(msg, r.payload...)
		if len(msg) >= 4 && len(msg) >= 4+(int(msg[1])<<16|int(msg[2])<<8|int(msg[3])) {
			break
		}
	}
	if len(msg) < 4 || msg[0] != handshakeClientHello {
		return nil, false
	}
	n := int(msg[1])<<16 | int(msg[2])<<8 | int(msg[3])
	if len(msg) < 4+n {
		return nil, false
	}
	b := msg[4 : 4+n]
	skip := func(k, lenBytes int) bool { // k fixed bytes, then a vector with a lenBytes length
		if len(b) < k+lenBytes {
			return false
		}
		l := 0
		for _, x := range b[k : k+lenBytes] {
			l = l<<8 | int(x)
		}
		if len(b) < k+lenBytes+l {
			return false
		}
		b = b[k+lenBytes+l:]
		return true
	}
	// version(2) random(32) session_id<1>, cipher_suites<2>, compression<1>
	if !skip(34, 1) || !skip(0, 2) || !skip(0, 1) || len(b) < 2 {
		return nil, false
	}
	b = b[2:] // extensions length
	for len(b) >= 4 {
		t, l := binary.BigEndian.Uint16(b), int(binary.BigEndian.Uint16(b[2:]))
		if len(b) < 4+l {
			return nil, false
		}
		if t == typ {
			return b[4 : 4+l], true
		}
		b = b[4+l:]
	}
	return nil, false
}

type tlsRecord struct {
	typ     byte
	header  []byte // the 5-byte record header
	payload []byte
}

// tlsRecords splits a captured byte stream into whole records; a cut-off last
// record is left out.
func tlsRecords(raw []byte) []tlsRecord {
	var out []tlsRecord
	for len(raw) >= 5 {
		n := int(binary.BigEndian.Uint16(raw[3:5]))
		if len(raw) < 5+n {
			break
		}
		out = append(out, tlsRecord{typ: raw[0], header: raw[:5], payload: raw[5 : 5+n]})
		raw = raw[5+n:]
	}
	return out
}

// helloRandom returns the random of the hello (msgType) that opens the stream.
func helloRandom(raw []byte, msgType byte) ([32]byte, bool) {
	if len(raw) < 5+4+2+32 || raw[0] != recordHandshake || raw[5] != msgType {
		return [32]byte{}, false
	}
	return [32]byte(raw[11:43]), true
}

// clientPlaintext decrypts the client's application data from its captured raw
// bytes, up to limit. ok is false when it cannot be decrypted (no secrets, a
// version or suite this does not know, a record that does not open).
func clientPlaintext(clientRaw, serverRaw []byte, version, suite uint16, s *tlsSecrets, limit int) (plain []byte, truncated, ok bool) {
	if s == nil {
		return nil, false, false
	}
	switch version {
	case tls.VersionTLS13:
		return plaintextTLS13(clientRaw, suite, s, limit)
	case tls.VersionTLS12:
		sr, found := helloRandom(serverRaw, handshakeServerHello)
		cr, found2 := helloRandom(clientRaw, handshakeClientHello)
		if !found || !found2 {
			return nil, false, false
		}
		return plaintextTLS12(clientRaw, sr, cr, suite, s, limit)
	}
	return nil, false, false
}

// appendLimited adds data to plain up to limit, reporting whether some was cut.
func appendLimited(plain, data []byte, limit int) ([]byte, bool) {
	room := limit - len(plain)
	if len(data) > room {
		return append(plain, data[:max(room, 0)]...), true
	}
	return append(plain, data...), false
}

// --- TLS 1.3 (RFC 8446) ---

func suiteHashTLS13(suite uint16) (func() hash.Hash, int, bool) {
	switch suite {
	case tls.TLS_AES_128_GCM_SHA256:
		return sha256.New, 16, true
	case tls.TLS_AES_256_GCM_SHA384:
		return sha512.New384, 32, true
	case tls.TLS_CHACHA20_POLY1305_SHA256:
		return sha256.New, 32, true
	}
	return nil, 0, false
}

func hkdfExpandLabel(h func() hash.Hash, secret []byte, label string, length int) ([]byte, error) {
	full := "tls13 " + label
	info := make([]byte, 0, 4+len(full))
	info = binary.BigEndian.AppendUint16(info, uint16(length))
	info = append(info, byte(len(full)))
	info = append(info, full...)
	info = append(info, 0) // empty context
	return hkdf.Expand(h, secret, string(info), length)
}

// tls13Opener opens one direction's records under one traffic secret.
type tls13Opener struct {
	aead cipher.AEAD
	iv   []byte
	seq  uint64
}

func newTLS13Opener(suite uint16, secret []byte) (*tls13Opener, bool) {
	h, keyLen, ok := suiteHashTLS13(suite)
	if !ok || secret == nil {
		return nil, false
	}
	key, err := hkdfExpandLabel(h, secret, "key", keyLen)
	if err != nil {
		return nil, false
	}
	iv, err := hkdfExpandLabel(h, secret, "iv", 12)
	if err != nil {
		return nil, false
	}
	var aead cipher.AEAD
	if suite == tls.TLS_CHACHA20_POLY1305_SHA256 {
		aead, err = chacha20poly1305.New(key)
	} else {
		var b cipher.Block
		if b, err = aes.NewCipher(key); err == nil {
			aead, err = cipher.NewGCM(b)
		}
	}
	if err != nil {
		return nil, false
	}
	return &tls13Opener{aead: aead, iv: iv}, true
}

// open returns the record's inner content and its real content type.
func (o *tls13Opener) open(r tlsRecord) ([]byte, byte, bool) {
	nonce := xorSeq(o.iv, o.seq)
	inner, err := o.aead.Open(nil, nonce, r.payload, r.header)
	if err != nil {
		return nil, 0, false
	}
	o.seq++
	i := len(inner) - 1
	for i >= 0 && inner[i] == 0 { // padding
		i--
	}
	if i < 0 {
		return nil, 0, false
	}
	return inner[:i], inner[i], true
}

func xorSeq(iv []byte, seq uint64) []byte {
	nonce := append([]byte(nil), iv...)
	for i := 0; i < 8; i++ {
		nonce[len(nonce)-1-i] ^= byte(seq >> (8 * i))
	}
	return nonce
}

// hasHandshakeMsg reports whether the handshake messages in data include typ.
func hasHandshakeMsg(data []byte, typ byte) bool {
	for len(data) >= 4 {
		if data[0] == typ {
			return true
		}
		n := int(data[1])<<16 | int(data[2])<<8 | int(data[3])
		if len(data) < 4+n {
			return false
		}
		data = data[4+n:]
	}
	return false
}

func plaintextTLS13(raw []byte, suite uint16, s *tlsSecrets, limit int) ([]byte, bool, bool) {
	o, ok := newTLS13Opener(suite, s.clientHandshake)
	if !ok {
		return nil, false, false
	}
	plain, app, truncated := []byte{}, false, false
	for _, r := range tlsRecords(raw) {
		if r.typ != recordApplicationData {
			continue // ClientHello(s), the compatibility CCS
		}
		content, typ, ok := o.open(r)
		if !ok {
			if !app {
				return nil, false, false
			}
			break
		}
		if !app {
			if typ == recordHandshake && hasHandshakeMsg(content, handshakeFinished) {
				if o, ok = newTLS13Opener(suite, s.clientTraffic); !ok {
					return nil, false, false
				}
				app = true
			}
			continue
		}
		if typ != recordApplicationData {
			break // an alert, or a post-handshake message (KeyUpdate is not followed)
		}
		var cut bool
		if plain, cut = appendLimited(plain, content, limit); cut {
			truncated = true
			break
		}
	}
	if !app {
		return nil, false, false
	}
	return plain, truncated, true
}

// --- TLS 1.2 (RFC 5246, 5288, 7905) ---

type tls12Suite struct {
	prf        func() hash.Hash
	macLen     int
	keyLen     int
	fixedIVLen int
	mode       byte // 'g' AES-GCM, 'c' ChaCha20-Poly1305, 'b' AES-CBC
}

var tls12Suites = map[uint16]tls12Suite{
	tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:         {sha256.New, 0, 16, 4, 'g'},
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:       {sha256.New, 0, 16, 4, 'g'},
	tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:         {sha512.New384, 0, 32, 4, 'g'},
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:       {sha512.New384, 0, 32, 4, 'g'},
	tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:   {sha256.New, 0, 32, 12, 'c'},
	tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256: {sha256.New, 0, 32, 12, 'c'},
	tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA:            {sha256.New, 20, 16, 16, 'b'},
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA:          {sha256.New, 20, 16, 16, 'b'},
	tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:            {sha256.New, 20, 32, 16, 'b'},
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:          {sha256.New, 20, 32, 16, 'b'},
}

// prf12 is the TLS 1.2 PRF: P_hash(secret, label + seed).
func prf12(h func() hash.Hash, secret []byte, label string, seed []byte, n int) []byte {
	ls := append([]byte(label), seed...)
	mac := hmac.New(h, secret)
	mac.Write(ls)
	a := mac.Sum(nil)
	var out []byte
	for len(out) < n {
		mac.Reset()
		mac.Write(a)
		mac.Write(ls)
		out = mac.Sum(out)
		mac.Reset()
		mac.Write(a)
		a = mac.Sum(nil)
	}
	return out[:n]
}

func plaintextTLS12(raw []byte, serverRandom, clientRandom [32]byte, suite uint16, s *tlsSecrets, limit int) ([]byte, bool, bool) {
	cs, ok := tls12Suites[suite]
	if !ok || len(s.master) != 48 {
		return nil, false, false
	}
	kb := prf12(cs.prf, s.master, "key expansion", append(serverRandom[:], clientRandom[:]...),
		2*cs.macLen+2*cs.keyLen+2*cs.fixedIVLen)
	key := kb[2*cs.macLen : 2*cs.macLen+cs.keyLen]
	iv := kb[2*cs.macLen+2*cs.keyLen : 2*cs.macLen+2*cs.keyLen+cs.fixedIVLen]

	var aead cipher.AEAD
	var block cipher.Block
	var err error
	switch cs.mode {
	case 'c':
		aead, err = chacha20poly1305.New(key)
	case 'g':
		if block, err = aes.NewCipher(key); err == nil {
			aead, err = cipher.NewGCM(block)
		}
	case 'b':
		block, err = aes.NewCipher(key)
	}
	if err != nil {
		return nil, false, false
	}

	var seq uint64
	open := func(r tlsRecord) ([]byte, bool) {
		defer func() { seq++ }()
		ad := func(n int) []byte {
			b := binary.BigEndian.AppendUint64(nil, seq)
			b = append(b, r.header[:3]...)
			return binary.BigEndian.AppendUint16(b, uint16(n))
		}
		p := r.payload
		switch cs.mode {
		case 'g':
			if len(p) < 8+aead.Overhead() {
				return nil, false
			}
			nonce := append(append([]byte(nil), iv...), p[:8]...)
			out, err := aead.Open(nil, nonce, p[8:], ad(len(p)-8-aead.Overhead()))
			return out, err == nil
		case 'c':
			if len(p) < aead.Overhead() {
				return nil, false
			}
			out, err := aead.Open(nil, xorSeq(iv, seq), p, ad(len(p)-aead.Overhead()))
			return out, err == nil
		default: // CBC: explicit IV, then data || MAC || padding
			bs := block.BlockSize()
			if len(p) < 2*bs || len(p)%bs != 0 {
				return nil, false
			}
			out := make([]byte, len(p)-bs)
			cipher.NewCBCDecrypter(block, p[:bs]).CryptBlocks(out, p[bs:])
			pad := int(out[len(out)-1])
			if pad+1+cs.macLen > len(out) {
				return nil, false
			}
			for _, b := range out[len(out)-1-pad:] {
				if int(b) != pad {
					return nil, false
				}
			}
			return out[:len(out)-1-pad-cs.macLen], true // the MAC is not checked: this only reads
		}
	}

	plain, encrypted, finished, truncated := []byte{}, false, false, false
	for _, r := range tlsRecords(raw) {
		if !encrypted {
			encrypted = r.typ == recordChangeCipherSpec
			continue
		}
		content, ok := open(r)
		if !ok {
			if !finished {
				return nil, false, false
			}
			break
		}
		if !finished {
			if r.typ != recordHandshake || !hasHandshakeMsg(content, handshakeFinished) {
				return nil, false, false
			}
			finished = true
			continue
		}
		if r.typ != recordApplicationData {
			break // an alert, or renegotiation
		}
		var cut bool
		if plain, cut = appendLimited(plain, content, limit); cut {
			truncated = true
			break
		}
	}
	if !finished {
		return nil, false, false
	}
	return plain, truncated, true
}

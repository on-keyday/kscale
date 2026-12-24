package server

import (
	"bytes"

	"codeberg.org/miekg/dns"
	"golang.org/x/crypto/cryptobyte"
)

// maxUDPSize is the largest response sent over UDP, whatever the client offers: it
// fits into IPv6's minimum MTU, so it is not fragmented (cf. RFC 9715).
const maxUDPSize = 1232

const headerSize = 12

// unknownType is a question of a type that the dns package does not know, and which it
// would write back as type 0.
type unknownType struct {
	dns.RFC3597
	qtype uint16
}

func (u *unknownType) Type() uint16 { return u.qtype }

// queryInfo is what respond needs of a query besides its header and question.
type queryInfo struct {
	qtype   uint16
	edns    bool // it has an OPT record
	udpSize int  // the largest response it takes over UDP
	version uint8
}

// inspect reads query up to its end, which has one question. It returns false if the
// query is malformed, or its name is one the dns package cannot write back: compressed, or
// with a dot in a label. The dns package itself refuses a query with an EDNS option it
// does not know, which has to be ignored (RFC 6891, 6.1.2).
func inspect(query []byte) (info queryInfo, ok bool) {
	info.udpSize = dns.MinMsgSize
	s := cryptobyte.String(query)
	var counts [3]uint16
	if !s.Skip(6) || !s.ReadUint16(&counts[0]) || !s.ReadUint16(&counts[1]) || !s.ReadUint16(&counts[2]) {
		return info, false
	}
	for {
		var label cryptobyte.String
		if !s.ReadUint8LengthPrefixed(&label) || len(label) > 63 || bytes.IndexByte(label, '.') >= 0 {
			return info, false
		}
		if len(label) == 0 {
			break
		}
	}
	if !s.ReadUint16(&info.qtype) || !s.Skip(2) {
		return info, false
	}
	for range int(counts[0]) + int(counts[1]) + int(counts[2]) {
		root := len(s) > 0 && s[0] == 0
		var rrtype, class uint16
		var ttl uint32
		var data cryptobyte.String
		if !skipName(&s) || !s.ReadUint16(&rrtype) || !s.ReadUint16(&class) || !s.ReadUint32(&ttl) || !s.ReadUint16LengthPrefixed(&data) {
			return info, false
		}
		if rrtype == dns.TypeOPT {
			if info.edns || !root {
				return info, false
			}
			info.edns, info.udpSize, info.version = true, max(int(class), dns.MinMsgSize), uint8(ttl>>16)
		}
	}
	return info, s.Empty()
}

func skipName(s *cryptobyte.String) bool {
	for {
		var n uint8
		switch {
		case !s.ReadUint8(&n):
			return false
		case n == 0:
			return true
		case n >= 0xc0: // a pointer ends the name
			return s.Skip(1)
		case n > 63 || !s.Skip(int(n)):
			return false
		}
	}
}

// respond returns the response to query, nil if there is none to give: to what is not a
// query, which might be another server's response.
func (s *server) respond(query []byte, via transport) []byte {
	s.confLock.RLock()
	z, metrics := s.zone, s.metrics
	s.confLock.RUnlock()
	metrics.IncrementRequestsTotal()
	q := &dns.Msg{Data: query, Options: dns.MsgOptionUnpackQuestion}
	err := q.Unpack() // sets the header first
	if len(query) < headerSize || q.Response {
		metrics.IncrementErrorsTotal()
		return nil
	}
	// Bits that are not understood are not copied (RFC 8906).
	resp := &dns.Msg{}
	resp.ID, resp.Opcode, resp.RecursionDesired, resp.Response = q.ID, q.Opcode, q.RecursionDesired, true
	header := resp.MsgHeader
	info, ok := inspect(query)
	if info.edns { // an EDNS query gets an EDNS response
		resp.UDPSize = maxUDPSize
	}
	switch {
	case q.Opcode != dns.OpcodeQuery:
		resp.Rcode = dns.RcodeNotImplemented
	case err != nil || len(q.Question) != 1 || !ok:
		resp.Rcode = dns.RcodeFormatError
	default:
		question := q.Question[0]
		if u, ok := question.(*dns.RFC3597); ok {
			question = &unknownType{RFC3597: *u, qtype: info.qtype}
		}
		resp.Question = []dns.RR{question}
		switch {
		case info.version != 0:
			resp.Rcode = dns.RcodeBadVers
		case question.Header().Class != dns.ClassINET:
			resp.Rcode = dns.RcodeRefused
		default:
			z.lookup(resp, question.Header().Name, info.qtype)
		}
	}
	limit := dns.MaxMsgSize
	if via != viaTCP {
		limit = min(info.udpSize, maxUDPSize)
	}
	if via == viaUDPOver {
		limit = min(limit, len(query))
	}
	data, err := packWithin(resp, limit)
	if err != nil {
		s.logger.Error("dns server: failed to pack a response", "error", err)
		resp = &dns.Msg{MsgHeader: header}
		resp.Rcode = dns.RcodeServerFailure
		if data, err = packWithin(resp, limit); err != nil {
			metrics.IncrementErrorsTotal()
			return nil
		}
	}
	if resp.Rcode != dns.RcodeSuccess && resp.Rcode != dns.RcodeNameError {
		metrics.IncrementErrorsTotal()
	}
	metrics.IncrementResponsesTotal()
	return data
}

// packWithin packs m into at most limit bytes. The additional section may be left out
// silently; if that is not enough, the client is told to ask again over TCP.
func packWithin(m *dns.Msg, limit int) ([]byte, error) {
	err := m.Pack()
	if err == nil && len(m.Data) > limit {
		m.Extra, m.Data = nil, nil
		err = m.Pack()
	}
	if err == nil && len(m.Data) > limit {
		m.Answer, m.Ns, m.Data = nil, nil, nil
		m.Truncated = true
		err = m.Pack()
	}
	return m.Data, err
}

package server_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"github.com/on-keyday/kscale/dns/server"
)

// start runs a server for example.test with the VIPs 192.0.2.1 and .2 and returns its address.
func start(t *testing.T, set ...func(server.Server)) (server.Server, string) {
	t.Helper()
	return startIdle(t, 10*time.Second, set...)
}

func startIdle(t *testing.T, idle time.Duration, set ...func(server.Server)) (server.Server, string) {
	t.Helper()
	srv := server.NewServerWithIdle(idle, slog.New(slog.DiscardHandler))
	must(t, srv.SetDomain("example.test"))
	must(t, srv.SetV4VIPs(addrs("192.0.2.1", "192.0.2.2"), nil))
	for _, f := range set {
		f(srv)
	}
	var err error
	for range 20 { // the port may be taken for TCP
		var c net.PacketConn
		if c, err = net.ListenPacket("udp", ":0"); err != nil {
			t.Fatal(err)
		}
		port := c.LocalAddr().(*net.UDPAddr).Port
		c.Close()
		must(t, srv.SetPort(uint16(port)))
		if err = srv.Start(t.Context()); err == nil {
			t.Cleanup(func() { srv.Stop() })
			return srv, fmt.Sprintf("127.0.0.1:%d", port)
		}
	}
	t.Fatal(err)
	return nil, ""
}

func query(name string, qtype uint16) *dns.Msg { return dns.NewMsg(name, qtype) }

func exchange(t *testing.T, network, addr string, q *dns.Msg) *dns.Msg {
	t.Helper()
	q.Data = nil
	r, err := dns.Exchange(t.Context(), q, network, addr)
	if err != nil {
		t.Fatalf("%s %v: %v", network, q.Question, err)
	}
	if !r.Response {
		t.Fatalf("QR is not set: %v", r)
	}
	return r
}

// rdata is the records without owner, TTL and class, e.g. "A 192.0.2.1".
func rdata(rrs []dns.RR) (out []string) {
	for _, rr := range rrs {
		f := strings.Fields(rr.String())
		out = append(out, strings.Join(f[3:], " "))
	}
	return out
}

func TestAnswers(t *testing.T) {
	_, addr := start(t, func(s server.Server) {
		must(t, s.SetNameservers([]string{"ns1.example.test=192.0.2.53", "NS1.example.test.=2001:db8::53", "ns.other.example", "ns3.example.test"}))
		must(t, s.AddSubdomain("a.Deep", addrs("198.51.100.1")))
		must(t, s.SetAcmeToken("Example.test", "tok"))
	})
	vips := []string{"A 192.0.2.1", "A 192.0.2.2"}
	ns := []string{"NS ns1.example.test.", "NS ns.other.example.", "NS ns3.example.test."}
	const (
		ok, nx, refused, servfail = dns.RcodeSuccess, dns.RcodeNameError, dns.RcodeRefused, dns.RcodeServerFailure
	)
	for _, c := range []struct {
		name   string
		qtype  uint16
		rcode  uint16
		answer []string
	}{
		{"example.test.", dns.TypeA, ok, vips},
		{"eXaMpLe.TeSt.", dns.TypeA, ok, vips},
		{"example.test.", dns.TypeAAAA, ok, nil},
		{"example.test.", dns.TypeCAA, ok, nil},
		{"example.test.", dns.TypeHTTPS, ok, nil},
		{"example.test.", dns.TypeDS, ok, nil},
		{"example.test.", dns.TypeANY, ok, vips},
		{"example.test.", dns.TypeNS, ok, ns},
		{"example.test.", dns.TypeAXFR, refused, nil},
		{"nope.example.test.", dns.TypeA, nx, nil},
		{"NOPE.example.test.", dns.TypeHTTPS, nx, nil},
		{"a.deep.example.test.", dns.TypeA, ok, []string{"A 198.51.100.1"}},
		{"deep.example.test.", dns.TypeA, ok, nil}, // empty non-terminal
		{"_acme-challenge.example.test.", dns.TypeTXT, ok, []string{`TXT "tok"`}},
		{"_acme-challenge.example.test.", dns.TypeA, ok, nil},
		{"ns1.example.test.", dns.TypeA, ok, []string{"A 192.0.2.53"}},
		{"ns1.example.test.", dns.TypeAAAA, ok, []string{"AAAA 2001:db8::53"}},
		{"ns3.example.test.", dns.TypeA, servfail, nil},
		{"ns3.example.test.", dns.TypeTXT, ok, nil},
		{"example.org.", dns.TypeA, refused, nil},
		{"notexample.test.", dns.TypeA, refused, nil},
		{"test.", dns.TypeSOA, refused, nil},
		{".", dns.TypeNS, refused, nil},
	} {
		for _, network := range []string{"udp", "tcp"} {
			r := exchange(t, network, addr, query(c.name, c.qtype))
			what := fmt.Sprintf("%s %s %s", network, c.name, dns.TypeToString[c.qtype])
			if r.Rcode != c.rcode || r.Truncated {
				t.Errorf("%s: rcode %d, TC %v; want %d, false", what, r.Rcode, r.Truncated, c.rcode)
			}
			if got := rdata(r.Answer); !slices.Equal(got, c.answer) {
				t.Errorf("%s: answer %q, want %q", what, got, c.answer)
			}
			for _, rr := range r.Answer {
				if rr.Header().Name != c.name {
					t.Errorf("%s: owner %q", what, rr.Header().Name)
				}
			}
			if len(r.Question) != 1 || r.Question[0].Header().Name != c.name || dns.RRToType(r.Question[0]) != c.qtype {
				t.Errorf("%s: question %v", what, r.Question)
			}
			authoritative := c.rcode == ok || c.rcode == nx
			if r.Authoritative != authoritative {
				t.Errorf("%s: AA %v", what, r.Authoritative)
			}
			if negative := authoritative && c.answer == nil; !negative {
				if len(r.Ns) != 0 {
					t.Errorf("%s: authority %v", what, r.Ns)
				}
			} else if len(r.Ns) != 1 {
				t.Errorf("%s: authority %v, want the SOA", what, r.Ns)
			} else if soa, isSOA := r.Ns[0].(*dns.SOA); !isSOA || soa.Hdr.Name != "example.test." || soa.Minttl == 0 || soa.Hdr.TTL > soa.Minttl {
				t.Errorf("%s: authority %v", what, r.Ns)
			}
		}
	}
	if got := rdata(exchange(t, "udp", addr, query("example.test.", dns.TypeNS)).Extra); !slices.Equal(got, []string{"A 192.0.2.53", "AAAA 2001:db8::53"}) {
		t.Errorf("glue = %q", got)
	}
}

// raw sends data over UDP and returns the response, nil if none came.
func raw(t *testing.T, addr string, data []byte, wait time.Duration) []byte {
	t.Helper()
	c, err := net.Dial("udp", addr)
	must(t, err)
	defer c.Close()
	_, err = c.Write(data)
	must(t, err)
	c.SetReadDeadline(time.Now().Add(wait))
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		return nil
	}
	return buf[:n]
}

func packed(t *testing.T, q *dns.Msg) []byte {
	t.Helper()
	must(t, q.Pack())
	return q.Data
}

// A type the dns package has no name for comes back in the question as it was asked.
func TestUnknownType(t *testing.T) {
	_, addr := start(t)
	q := packed(t, query("example.test.", dns.TypeA))
	q[len(q)-4], q[len(q)-3] = 0xfe, 0x01
	r := raw(t, addr, q, 5*time.Second)
	if len(r) < len(q) || string(r[12:len(q)]) != string(q[12:]) {
		t.Fatalf("question % x, want % x", r, q)
	}
	m := &dns.Msg{Data: r}
	must(t, m.Unpack())
	if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 0 || len(m.Ns) != 1 {
		t.Fatalf("not NODATA: %v", m)
	}
}

func TestOddQueries(t *testing.T) {
	srv, addr := start(t)
	base := func() []byte { return packed(t, query("example.test.", dns.TypeA)) }
	chaos := query("version.bind.", dns.TypeTXT)
	chaos.Question[0].Header().Class = dns.ClassCHAOS
	edns1 := query("example.test.", dns.TypeA)
	edns1.UDPSize = 1400
	v1 := packed(t, edns1)
	v1[len(v1)-5] = 1                     // OPT version
	withOption := func(q []byte) []byte { // 100 is assigned to nothing
		q = append(slices.Clone(q), 0, 100, 0, 1, 'x')
		q[len(q)-6] = 5 // the OPT record's RDLENGTH
		return q
	}
	edns0 := query("example.test.", dns.TypeA)
	edns0.UDPSize = 1400
	v0 := packed(t, edns0)
	twoOPT := append(slices.Clone(v0), v0[len(v0)-11:]...)
	twoOPT[11] = 2
	notify := base()
	notify[2] |= dns.OpcodeNotify << 3
	response := base()
	response[2] |= 0x80
	dotted := append(base()[:12], []byte("\x03a.b\x07example\x04test\x00\x00\x01\x00\x01")...)
	for _, c := range []struct {
		name  string
		data  []byte
		rcode int // -1: no response
	}{
		{"class CH", packed(t, chaos), dns.RcodeRefused},
		{"EDNS version 1", v1, dns.RcodeBadVers},
		{"unknown EDNS option", withOption(v0), dns.RcodeSuccess},
		{"EDNS version 1, unknown option", withOption(v1), dns.RcodeBadVers},
		{"two OPT records", twoOPT, dns.RcodeFormatError},
		{"bytes after the end", append(base(), 0), dns.RcodeFormatError},
		{"NOTIFY", notify, dns.RcodeNotImplemented},
		{"cut short", base()[:20], dns.RcodeFormatError},
		{"no question", append(append(base()[:4], 0, 0), base()[6:12]...), dns.RcodeFormatError},
		{"dot in a label", dotted, dns.RcodeFormatError},
		{"a response", response, -1},
		{"no header", base()[:5], -1},
	} {
		if c.rcode < 0 { // over the network, no response is one that did not come yet
			if r := server.Respond(srv, slices.Clone(c.data), false); r != nil {
				t.Errorf("%s: response % x", c.name, r)
			}
			continue
		}
		r := raw(t, addr, c.data, 5*time.Second)
		m := &dns.Msg{Data: r}
		if err := m.Unpack(); err != nil {
			t.Errorf("%s: %v", c.name, err)
		} else if int(m.Rcode) != c.rcode || m.ID != uint16(c.data[0])<<8|uint16(c.data[1]) || m.Truncated {
			t.Errorf("%s: %v", c.name, m)
		} else if strings.Contains(c.name, "EDNS") != (m.UDPSize > 0) && c.rcode != dns.RcodeFormatError {
			t.Errorf("%s: OPT in the response: %v", c.name, m)
		}
	}
}

func TestTruncation(t *testing.T) {
	const n = 60 // 60*16 bytes: too much for 512, not for 1232
	var many []netip.Addr
	for i := range n {
		many = append(many, netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}))
	}
	srv, addr := start(t, func(s server.Server) { must(t, s.SetV4VIPs(many, addrs("192.0.2.1", "192.0.2.2"))) })
	check := func(what, network string, size uint16, tc bool, answers, limit int) {
		t.Helper()
		q := query("example.test.", dns.TypeA)
		q.UDPSize = size
		r := exchange(t, network, addr, q)
		if r.Truncated != tc || len(r.Answer) != answers || len(r.Data) > limit {
			t.Errorf("%s: TC %v, %d answers, %d bytes", what, r.Truncated, len(r.Answer), len(r.Data))
		}
		if (r.UDPSize > 0) != (size > 0) {
			t.Errorf("%s: OPT in the response: %d", what, r.UDPSize)
		}
	}
	check("no EDNS", "udp", 0, true, 0, 512)
	check("EDNS", "udp", 1232, false, n, 1232)
	check("TCP", "tcp", 0, false, n, 65535)
	for i := range n {
		many = append(many, netip.AddrFrom4([4]byte{203, 0, 113, byte(i)}))
	}
	must(t, srv.SetV4VIPs(many, nil))
	check("more than the server sends over UDP", "udp", 4096, true, 0, 1232)
	check("TCP, more", "tcp", 0, false, 2*n, 65535)
}

func TestSerialFollowsTheContent(t *testing.T) {
	srv, addr := start(t)
	serial := func() uint32 {
		return exchange(t, "udp", addr, query("example.test.", dns.TypeSOA)).Answer[0].(*dns.SOA).Serial
	}
	first := serial()
	time.Sleep(1100 * time.Millisecond)
	must(t, srv.SetDomain("example.test")) // pushed again
	must(t, srv.SetV4VIPs(addrs("192.0.2.2", "192.0.2.1"), nil))
	if got := serial(); got != first {
		t.Errorf("serial went from %d to %d without a change", first, got)
	}
	prev := first
	for i := range 3 { // within a second
		must(t, srv.SetAcmeToken("example.test", fmt.Sprint("t", i)))
		if got := serial(); got <= prev {
			t.Errorf("serial %d after %d", got, prev)
		} else {
			prev = got
		}
	}
}

func TestNameserversWithoutAddress(t *testing.T) {
	srv := server.NewServer(slog.New(slog.DiscardHandler))
	want := func(names ...string) {
		t.Helper()
		if got := srv.NameserversWithoutAddress(); !slices.Equal(got, names) {
			t.Errorf("without an address: %q, want %q", got, names)
		}
	}
	want()
	must(t, srv.SetDomain("example.test"))
	want("ns1.example.test")
	must(t, srv.SetNameservers([]string{"a.example.test=192.0.2.53", "b.example.test", "ns.other.example"}))
	want("b.example.test")
	for _, bad := range []string{"", "=192.0.2.1", "ns1.example.test=", "ns1.example.test=host", "a..b", "ns1.example.test=fe80::1%eth0"} {
		if err := srv.SetNameservers([]string{bad}); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	want("b.example.test")
}

// A server that was not told the VIPs yet must not deny the domain's address.
func TestNoVIPYet(t *testing.T) {
	_, addr := start(t, func(s server.Server) { must(t, s.SetV4VIPs(nil, addrs("192.0.2.1", "192.0.2.2"))) })
	if r := exchange(t, "udp", addr, query("example.test.", dns.TypeA)); r.Rcode != dns.RcodeServerFailure {
		t.Errorf("%v", r)
	}
	if r := exchange(t, "udp", addr, query("example.test.", dns.TypeAAAA)); r.Rcode != dns.RcodeSuccess || len(r.Ns) != 1 {
		t.Errorf("%v", r)
	}
}

func TestAnotherDomainDropsTheNameservers(t *testing.T) {
	srv, addr := start(t, func(s server.Server) { must(t, s.SetNameservers([]string{"a.example.test=192.0.2.53"})) })
	ns := func(domain, want string) {
		t.Helper()
		if got := rdata(exchange(t, "udp", addr, query(domain, dns.TypeNS)).Answer); !slices.Equal(got, []string{"NS " + want}) {
			t.Errorf("%s: %q, want %s", domain, got, want)
		}
	}
	must(t, srv.SetDomain("Example.test."))
	ns("example.test.", "a.example.test.")
	must(t, srv.SetDomain("other.test"))
	ns("other.test.", "ns1.other.test.")
	must(t, srv.SetDomain("third.test", "b.third.test=192.0.2.54"))
	ns("third.test.", "b.third.test.")
}

// A mail address that is no name must not spoil the SOA, and with it the negative answers.
func TestBadMail(t *testing.T) {
	_, addr := start(t, func(s server.Server) { must(t, s.SetMailAddress("a..b@example.test")) })
	if r := exchange(t, "udp", addr, query("nope.example.test.", dns.TypeA)); r.Rcode != dns.RcodeNameError || len(r.Ns) != 1 {
		t.Errorf("%v", r)
	}
}

func TestTCPConnections(t *testing.T) {
	const idle = 300 * time.Millisecond
	_, addr := startIdle(t, idle)
	dial := func() net.Conn {
		t.Helper()
		c, err := net.Dial("tcp", addr)
		must(t, err)
		t.Cleanup(func() { c.Close() })
		c.SetDeadline(time.Now().Add(5 * time.Second))
		return c
	}
	q := packed(t, query("example.test.", dns.TypeA))
	framed := append([]byte{0, byte(len(q))}, q...)
	read := func(c net.Conn) error {
		m := &dns.Msg{Data: make([]byte, 512)}
		if _, err := m.ReadFrom(c); err != nil {
			return err
		}
		if err := m.Unpack(); err != nil {
			return err
		}
		if len(m.Answer) != 2 {
			return fmt.Errorf("answer %v", m)
		}
		return nil
	}

	begin := time.Now()
	c := dial() // two queries at once, and one in pieces
	_, err := c.Write(slices.Concat(framed, framed, framed[:9]))
	must(t, err)
	time.Sleep(20 * time.Millisecond)
	_, err = c.Write(framed[9:])
	must(t, err)
	for range 3 {
		must(t, read(c))
	}
	if _, err := io.ReadAll(c); err != nil {
		t.Errorf("the idle connection: %v", err)
	}
	if d := time.Since(begin); d < idle {
		t.Errorf("closed after %v", d)
	}

	// Bytes that trickle in do not keep a connection open. A server that let them would
	// do so for ever, so the limit here may be far from the idle timeout.
	c = dial()
	must(t, c.SetDeadline(time.Now().Add(30*time.Second)))
	for i := 0; ; i++ {
		if _, err := c.Write(framed[i%2 : i%2+1]); errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal("a slow query holds the connection")
		} else if err != nil {
			break
		}
		time.Sleep(idle / 10)
		framed[0], framed[1] = 0, 200
	}
	framed[1] = byte(len(q))

	// One host gets so many connections and no more; Stop closes them.
	var srv server.Server
	srv, addr = start(t)
	open := 0
	var held []net.Conn
	for range server.MaxTCPConnsPerHost + 5 {
		c := dial()
		c.Write(framed)
		if read(c) == nil {
			open++
			held = append(held, c)
		}
	}
	if open != server.MaxTCPConnsPerHost {
		t.Errorf("%d connections were served, want %d", open, server.MaxTCPConnsPerHost)
	}
	must(t, srv.Stop())
	for _, c := range held {
		c.SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, err := c.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal("a connection is open after Stop")
		}
	}
	if err := srv.Start(context.Background()); err != nil {
		t.Errorf("start again on the same port: %v", err)
	}
}

// The limit for all the connections together holds as well as the one for a single host:
// MaxTCPConns of them, from hosts with fewer than each may have, are all served. One
// more, from another host, is served in place of the one that has been idle for the longest
// of a host that has the most; one more from a host with as many as any is not.
func TestTCPConnectionsInAll(t *testing.T) {
	_, addr := startIdle(t, time.Minute) // no connection may be closed while they are counted
	q := packed(t, query("example.test.", dns.TypeA))
	framed := append([]byte{0, byte(len(q))}, q...)

	// The sources are all in 127.0.0.0/8, which every loopback has, so a dial that fails
	// here is not something to skip over.
	dial := func(host string) net.Conn {
		t.Helper()
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(host)}}
		c, err := d.DialContext(t.Context(), "tcp", addr)
		if err != nil {
			t.Fatalf("dial from %s: %v; the test needs to bind the loopback beyond 127.0.0.1", host, err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	read := func(c net.Conn) error {
		c.SetReadDeadline(time.Now().Add(10 * time.Second))
		m := &dns.Msg{Data: make([]byte, 512)}
		if _, err := m.ReadFrom(c); err != nil {
			return err
		}
		if err := m.Unpack(); err != nil {
			return err
		}
		if len(m.Answer) != 2 {
			return fmt.Errorf("answer %v", m)
		}
		return nil
	}

	const perHost = 15 // of server.MaxTCPConnsPerHost: that limit is not to be what refuses one
	var held []net.Conn
	host := 2
	for len(held) < server.MaxTCPConns {
		src := fmt.Sprintf("127.0.0.%d", host)
		for range perHost {
			if len(held) == server.MaxTCPConns {
				break
			}
			c := dial(src)
			if _, err := c.Write(framed); err != nil {
				t.Fatalf("%s: write: %v", src, err)
			}
			// Before the next one: the server is to see them in this order.
			if err := read(c); err != nil {
				t.Fatalf("one of the %d connections the server allows: %v", server.MaxTCPConns, err)
			}
			held = append(held, c)
		}
		host++
	}
	// A host that asks all the time loses a connection as well, but not that one.
	const busy = 0
	idlest := 1
	ask := func(c net.Conn) error {
		if _, err := c.Write(framed); err != nil {
			return err
		}
		return read(c)
	}
	must(t, ask(held[busy]))
	open := func(c net.Conn) bool { return ask(c) == nil }

	next := fmt.Sprintf("127.0.0.%d", host)
	c := dial(next)
	if err := ask(c); err != nil {
		t.Fatalf("a host with no connection was kept out by those with many: %v", err)
	}
	if open(held[idlest]) {
		t.Error("the connection that was idle for the longest is still open")
	}
	n := 1
	for i, c := range held {
		if i != idlest && open(c) {
			n++
		}
	}
	if n != server.MaxTCPConns {
		t.Errorf("%d connections are open, want %d", n, server.MaxTCPConns)
	}

	// 127.0.0.3 has as many as any other: nobody makes room for it.
	if err := ask(dial("127.0.0.3")); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("served one more from a host with %d: %v", perHost, err)
	}
}

// Beyond its rate a network gets no response that is larger than its query: it is told to
// ask over TCP, where it is answered in full.
func TestUDPRate(t *testing.T) {
	const rate = 5
	srv, addr := start(t, func(s server.Server) { server.SetUDPRate(s, rate) })
	full, cut := 0, 0
	for range 20 * rate { // takes far less than the 20 seconds that would let all through
		q := query("example.test.", dns.TypeA)
		r := exchange(t, "udp", addr, q)
		switch {
		case r.Truncated && len(r.Answer) == 0 && len(r.Data) <= len(q.Data):
			cut++
		case !r.Truncated && len(r.Answer) == 2:
			full++
		default:
			t.Fatalf("%v", r)
		}
	}
	if full < rate || cut == 0 {
		t.Errorf("%d full responses, %d cut short", full, cut)
	}
	if r := exchange(t, "tcp", addr, query("example.test.", dns.TypeA)); len(r.Answer) != 2 {
		t.Errorf("TCP: %v", r)
	}

	edns := query("nope.example.test.", dns.TypeA)
	edns.UDPSize = 1232
	for _, q := range [][]byte{packed(t, query("example.test.", dns.TypeNS)), packed(t, edns), packed(t, query("example.org.", dns.TypeA)), packed(t, edns)[:30]} {
		if r := server.RespondOverRate(srv, slices.Clone(q)); r == nil || len(r) > len(q) {
			t.Errorf("% x: % x is larger", q, r)
		}
	}
}

// Queries over UDP and TCP while the zone changes: each answer is that of one zone, and
// the race detector has something to look at.
func TestQueriesDuringChanges(t *testing.T) {
	srv, addr := start(t, func(s server.Server) {
		server.SetUDPRate(s, 1<<30)
		must(t, s.SetNameservers([]string{"ns1.example.test=192.0.2.53"}))
	})
	sets := [][]netip.Addr{addrs("192.0.2.1", "192.0.2.2"), addrs("198.51.100.1", "198.51.100.2", "198.51.100.3")}
	stop := make(chan struct{})
	var changes, clients sync.WaitGroup
	changes.Go(func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			err := errors.Join(
				srv.SetV4VIPs(sets[(i+1)%2], sets[i%2]),
				srv.SetNameservers([]string{fmt.Sprintf("ns%d.example.test=192.0.2.53", i%3)}),
				srv.SetAcmeToken("example.test", fmt.Sprint("t", i)),
				srv.ClearAcmeToken("example.test", fmt.Sprint("t", i)))
			if err != nil {
				t.Error(err)
				return
			}
		}
	})
	for _, network := range []string{"udp", "udp", "udp", "tcp"} {
		clients.Go(func() {
			rounds := 200
			if network == "tcp" {
				rounds = server.MaxTCPConnsPerHost / 3 // a connection each, if the server is slow to see them close
			}
			for range rounds {
				for _, qtype := range []uint16{dns.TypeA, dns.TypeNS, dns.TypeTXT} {
					r, err := dns.Exchange(t.Context(), query("example.test.", qtype), network, addr)
					if err != nil {
						t.Errorf("%s: %v", network, err)
						return
					}
					if qtype == dns.TypeA && !slices.Equal(rdata(r.Answer), rdataOf(sets[0])) && !slices.Equal(rdata(r.Answer), rdataOf(sets[1])) {
						t.Errorf("%s: a mix of two zones: %v", network, r.Answer)
					}
					if qtype == dns.TypeNS && (len(r.Answer) != 1 || len(r.Extra) != 1) {
						t.Errorf("%s: %v", network, r)
					}
				}
			}
		})
	}
	clients.Wait()
	close(stop)
	changes.Wait()
}

func rdataOf(vips []netip.Addr) (out []string) {
	for _, a := range vips {
		out = append(out, "A "+a.String())
	}
	return out
}

// A certificate for a name and its wildcard is validated with two tokens at once.
func TestAcmeTokens(t *testing.T) {
	srv, addr := start(t)
	want := func(tokens ...string) {
		t.Helper()
		var txt []string
		for _, s := range tokens {
			txt = append(txt, fmt.Sprintf("TXT %q", s))
		}
		if got := rdata(exchange(t, "udp", addr, query("_acme-challenge.example.test.", dns.TypeTXT)).Answer); !slices.Equal(got, txt) {
			t.Errorf("tokens %q, want %q", got, txt)
		}
	}
	for _, token := range []string{"apex", "wildcard", "apex"} {
		must(t, srv.SetAcmeToken("example.test", token))
	}
	want("apex", "wildcard")
	must(t, srv.ClearAcmeToken("example.test", "apex"))
	must(t, srv.ClearAcmeToken("example.test", "never set"))
	want("wildcard")
	must(t, srv.ResetAcmeToken("example.test"))
	want()
	for i := range 10 { // that nobody removed
		must(t, srv.SetAcmeToken("example.test", fmt.Sprint(i)))
	}
	want("2", "3", "4", "5", "6", "7", "8", "9")
}

func BenchmarkUDP(b *testing.B) {
	srv := server.NewServer(slog.New(slog.DiscardHandler))
	server.SetUDPRate(srv, 1<<30)
	srv.SetDomain("example.test")
	srv.SetV4VIPs(addrs("192.0.2.1", "192.0.2.2"), nil)
	const port = 25353
	srv.SetPort(port)
	if err := srv.Start(b.Context()); err != nil {
		b.Skip(err)
	}
	defer srv.Stop()
	q := query("example.test.", dns.TypeA)
	if err := q.Pack(); err != nil {
		b.Fatal(err)
	}
	b.SetParallelism(8)
	b.RunParallel(func(pb *testing.PB) {
		c, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			b.Error(err)
			return
		}
		defer c.Close()
		buf := make([]byte, 512)
		for pb.Next() {
			c.Write(q.Data)
			c.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, err := c.Read(buf); err != nil {
				b.Error(err)
				return
			}
		}
	})
}

func FuzzRespond(f *testing.F) {
	q := query("example.test.", dns.TypeA)
	q.UDPSize = 1232
	if err := q.Pack(); err != nil {
		f.Fatal(err)
	}
	f.Add(q.Data, false)
	f.Add(q.Data[:20], true)
	srv := server.NewServer(slog.New(slog.DiscardHandler))
	srv.SetDomain("example.test")
	f.Fuzz(func(t *testing.T, data []byte, tcp bool) {
		in := slices.Clone(data)
		r := server.Respond(srv, data, tcp)
		if len(in) < 12 || in[2]&0x80 != 0 {
			if r != nil {
				t.Fatalf("a response to what is no query: % x", r)
			}
			return
		}
		m := &dns.Msg{Data: r}
		if err := m.Unpack(); err != nil || !m.Response || r[0] != in[0] || r[1] != in[1] {
			t.Fatalf("% x: %v", r, err)
		}
	})
}

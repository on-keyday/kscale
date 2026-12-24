package server

import (
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"time"

	"codeberg.org/miekg/dns"
)

// The limits that RFC 9210 (4.5) gives for a server that is mostly asked over UDP.
const (
	maxTCPConns        = 150
	maxTCPConnsPerHost = 25
	tcpIdleTimeout     = 10 * time.Second
)

// listener answers DNS queries on one port, over UDP and TCP.
type listener struct {
	respond func(query []byte, via transport) []byte
	rate    *rateLimiter
	logger  *slog.Logger
	udp     *net.UDPConn
	tcp     net.Listener
	idle    time.Duration

	mu     sync.Mutex
	closed bool
	conns  map[net.Conn]*connInfo
}

// connInfo is what decides which connection has to go when there are too many.
type connInfo struct {
	host netip.Prefix
	used time.Time // when it was opened, or its last whole query came
}

// transport is the way a query came.
type transport uint8

const (
	viaUDP     transport = iota
	viaUDPOver           // from a network that is over its rate (udpRate)
	viaTCP
)

func listen(port uint16, idle time.Duration, rate uint32, logger *slog.Logger, respond func([]byte, transport) []byte) (*listener, error) {
	udp, err := net.ListenUDP("udp", &net.UDPAddr{Port: int(port)})
	if err != nil {
		return nil, err
	}
	tcp, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		udp.Close()
		return nil, err
	}
	l := &listener{respond: respond, logger: logger, udp: udp, tcp: tcp, idle: idle, rate: newRateLimiter(rate), conns: map[net.Conn]*connInfo{}}
	// One query waits for neither the answer to another nor its sending. All of them use
	// the one socket: with a socket each (SO_REUSEPORT) a second server could take the
	// port unnoticed.
	for range runtime.GOMAXPROCS(0) {
		go l.serveUDP()
	}
	go l.serveTCP()
	return l, nil
}

// close ends the listening and every connection. It may be called again.
func (l *listener) close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	l.udp.Close()
	l.tcp.Close()
	for c := range l.conns {
		c.Close()
	}
}

// failed is called with an error of the socket. It returns false if the listener was
// closed; else it waits a moment, as the error may last.
func (l *listener) failed(what string, err error) bool {
	l.mu.Lock()
	closed := l.closed
	l.mu.Unlock()
	if closed {
		return false
	}
	l.logger.Error("dns server: "+what, "error", err)
	time.Sleep(100 * time.Millisecond)
	return true
}

func (l *listener) serveUDP() {
	buf := make([]byte, dns.DefaultMsgSize)
	for {
		n, addr, err := l.udp.ReadFromUDPAddrPort(buf)
		if err != nil {
			if !l.failed("failed to read a UDP query", err) {
				return
			}
			continue
		}
		via := viaUDP
		if l.rate.over(addr.Addr(), time.Now()) {
			via = viaUDPOver
		}
		if resp := l.respond(buf[:n], via); resp != nil {
			if _, err := l.udp.WriteToUDPAddrPort(resp, addr); err != nil {
				l.logger.Debug("dns server: failed to write a UDP response", "error", err)
			}
		}
	}
}

func (l *listener) serveTCP() {
	for {
		c, err := l.tcp.Accept()
		if err != nil {
			if !l.failed("failed to accept a TCP connection", err) {
				return
			}
			continue
		}
		if !l.admit(c) {
			c.Close()
			continue
		}
		go l.serveConn(c)
	}
}

// admit registers c unless its host has too many connections. If there are too many in
// all, another one is closed for it (makeRoom).
func (l *listener) admit(c net.Conn) bool {
	host := hostOf(c.RemoteAddr())
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return false
	}
	n := 0
	for _, i := range l.conns {
		if i.host == host {
			n++
		}
	}
	if n >= maxTCPConnsPerHost || len(l.conns) >= maxTCPConns && !l.makeRoomLocked(n) {
		return false
	}
	l.conns[c] = &connInfo{host: host, used: time.Now()}
	return true
}

// makeRoomLocked closes a connection for a host that has n: of the hosts with the most
// connections, the one that has gone without a query for the longest. It returns false if
// no host has more than n. So a few hosts cannot keep the others out, however busy they
// keep their connections.
func (l *listener) makeRoomLocked(n int) bool {
	hosts := map[netip.Prefix]int{}
	for _, i := range l.conns {
		hosts[i.host]++
	}
	var victim net.Conn
	var v *connInfo
	for c, i := range l.conns {
		if v == nil || hosts[i.host] > hosts[v.host] || hosts[i.host] == hosts[v.host] && i.used.Before(v.used) {
			victim, v = c, i
		}
	}
	if v == nil || hosts[v.host] <= n {
		return false
	}
	delete(l.conns, victim)
	victim.Close()
	return true
}

// used notes that a whole query came on c.
func (l *listener) used(c net.Conn) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if i := l.conns[c]; i != nil {
		i.used = time.Now()
	}
}

// hostOf is the address, for IPv6 the /64: one host has all of it.
func hostOf(a net.Addr) netip.Prefix {
	t, ok := a.(*net.TCPAddr)
	if !ok {
		return netip.Prefix{}
	}
	ip := t.AddrPort().Addr().Unmap()
	bits := 64
	if ip.Is4() {
		bits = 32
	}
	p, _ := ip.Prefix(bits)
	return p
}

// serveConn answers the queries of c in turn until the client closes it, or takes longer
// than the idle timeout for a whole query or to take a response (RFC 7766, 6.2.3).
func (l *listener) serveConn(c net.Conn) {
	defer func() {
		c.Close()
		l.mu.Lock()
		delete(l.conns, c)
		l.mu.Unlock()
	}()
	for {
		c.SetDeadline(time.Now().Add(l.idle))
		q := &dns.Msg{Data: make([]byte, dns.MinMsgSize)}
		if _, err := q.ReadFrom(c); err != nil { // takes the length prefix off
			return
		}
		l.used(c)
		resp := l.respond(q.Data, viaTCP)
		if resp == nil {
			return
		}
		c.SetDeadline(time.Now().Add(l.idle))
		out := binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(resp)), uint16(len(resp)))
		if _, err := c.Write(append(out, resp...)); err != nil {
			return
		}
	}
}

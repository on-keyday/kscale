package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/sys/unix"
)

// smallPathConn is a client's socket behind a path that loses the server's datagrams of
// more than max bytes, which may change. Only net.PacketConn: quic-go then reads with ReadFrom.
type smallPathConn struct {
	net.PacketConn
	max *atomic.Int64
}

// newSmallPath returns a transport of a client on a socket of its own.
func newSmallPath(t *testing.T, max *atomic.Int64) *quic.Transport {
	t.Helper()
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	tr := &quic.Transport{Conn: smallPathConn{udp, max}}
	t.Cleanup(func() { tr.Close(); udp.Close() })
	return tr
}

func (c smallPathConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, from, err := c.PacketConn.ReadFrom(b)
		if err != nil || int64(n) <= c.max.Load() {
			return n, from, err
		}
	}
}

// TestQUICOverLeastMTU: the handshake completes over the smallest path QUIC is for, with
// UDP payloads of 1200 bytes (RFC 9000 14). An IPv6 link with an MTU of 1280 has 1232.
func TestQUICOverLeastMTU(t *testing.T) {
	_, addr := quicNode(t, func(*Server) {})
	var max atomic.Int64
	max.Store(1200)
	tr := newSmallPath(t, &max)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	c, err := tr.Dial(ctx, addr, &tls.Config{ServerName: "edge.test", InsecureSkipVerify: true, NextProtos: []string{"h3"}}, nil)
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	c.CloseWithError(0, "")
}

// TestQUICPathShrinks: an answer goes on when the path of its connection gets as small as
// QUIC allows in the middle of it, also when the client's address changed before.
func TestQUICPathShrinks(t *testing.T) {
	const part = 10 << 20 // enough for quic-go to find that the path carries more than 1200
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, 64<<10)
		for range 4 * part / len(b) {
			if _, err := w.Write(b); err != nil {
				return
			}
		}
	}))
	defer origin.Close()
	for name, moves := range map[string]bool{"same address": false, "after the address changed": true} {
		t.Run(name, func(t *testing.T) {
			_, addr := quicNode(t, func(s *Server) {
				if err := s.SetOrigin(origin.URL); err != nil {
					t.Fatal(err)
				}
			})
			var max atomic.Int64
			max.Store(65535)
			var conn *quic.Conn
			// Below the usual size of the socket's buffer, so that few datagrams are lost there:
			// quic-go cannot make the buffer of a smallPathConn larger.
			const window = 64 << 10
			h3 := &http3.Transport{
				TLSClientConfig: &tls.Config{ServerName: "edge.test", InsecureSkipVerify: true},
				QUICConfig: &quic.Config{
					InitialStreamReceiveWindow: window, MaxStreamReceiveWindow: window,
					InitialConnectionReceiveWindow: window, MaxConnectionReceiveWindow: window,
				},
				Dial: func(ctx context.Context, _ string, tc *tls.Config, qc *quic.Config) (*quic.Conn, error) {
					c, err := newSmallPath(t, &max).Dial(ctx, addr, tc, qc)
					conn = c
					return c, err
				},
			}
			defer h3.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://edge.test/big", nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := h3.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status %d", resp.StatusCode)
			}
			read := func(when string) {
				t.Helper()
				if n, err := io.CopyN(io.Discard, resp.Body, part); err != nil {
					t.Fatalf("%s: %d of %d bytes: %v", when, n, part, err)
				}
			}
			read("at first")
			if moves {
				p, err := conn.AddPath(newSmallPath(t, &max))
				if err != nil {
					t.Fatal(err)
				}
				if err := p.Probe(ctx); err != nil {
					t.Fatal(err)
				}
				if err := p.Switch(); err != nil {
					t.Fatal(err)
				}
				read("after the address changed")
			}
			max.Store(1200)
			read("after the path shrank")
		})
	}
}

// writtenOOB is a socket that keeps the control messages of the last write.
type writtenOOB struct {
	quic.OOBCapablePacketConn
	oob []byte
}

func (c *writtenOOB) WriteMsgUDP(b, oob []byte, _ *net.UDPAddr) (int, int, error) {
	c.oob = append([]byte(nil), oob...)
	return len(b), len(oob), nil
}

// TestObservedPacketConnOOB: a write loses the interface index of its packet info and
// nothing else. On a socket with an address of its own there is no packet info, and the
// message that then comes first, the segment size, stays.
func TestObservedPacketConnOOB(t *testing.T) {
	cmsg := func(level, typ int32, data ...byte) []byte {
		b := make([]byte, unix.CmsgSpace(len(data)))
		h := (*unix.Cmsghdr)(unsafe.Pointer(&b[0]))
		h.Level, h.Type = level, typ
		h.SetLen(unix.CmsgLen(len(data)))
		copy(b[unix.CmsgLen(0):], data)
		return b
	}
	addr16 := bytes.Repeat([]byte{0xaa}, 16)
	segment := cmsg(unix.IPPROTO_UDP, unix.UDP_SEGMENT, 0xb0, 0x04)
	for name, tc := range map[string]struct {
		client   string
		in, want []byte
	}{
		"IPv4 packet info": {"203.0.113.1",
			cmsg(unix.IPPROTO_IP, unix.IP_PKTINFO, 7, 7, 7, 7, 1, 2, 3, 4, 5, 6, 7, 8),
			cmsg(unix.IPPROTO_IP, unix.IP_PKTINFO, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8)},
		"IPv6 packet info": {"2001:db8::1",
			cmsg(unix.IPPROTO_IPV6, unix.IPV6_PKTINFO, append(bytes.Clone(addr16), 7, 7, 7, 7)...),
			cmsg(unix.IPPROTO_IPV6, unix.IPV6_PKTINFO, append(bytes.Clone(addr16), 0, 0, 0, 0)...)},
		"no packet info, IPv4": {"203.0.113.1", segment, segment},
		"no packet info, IPv6": {"2001:db8::1", bytes.Repeat(segment, 2), bytes.Repeat(segment, 2)},
		"nothing":              {"203.0.113.1", nil, nil},
	} {
		t.Run(name, func(t *testing.T) {
			w := &writtenOOB{}
			c := &ObservedPacketConn{OOBCapablePacketConn: w, logger: slog.New(slog.DiscardHandler)}
			if _, _, err := c.WriteMsgUDP([]byte("x"), bytes.Clone(tc.in), &net.UDPAddr{IP: net.ParseIP(tc.client), Port: 443}); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(w.oob, tc.want) {
				t.Errorf("wrote %x, want %x", w.oob, tc.want)
			}
		})
	}
}

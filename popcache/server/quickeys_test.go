package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/on-keyday/kscale/popcache/reqlog"
	"github.com/on-keyday/kscale/popcache/reqlog/quicwire"
)

// quicNode starts a popcache server on loopback and returns its HTTP/3 address.
func quicNode(t *testing.T, setup func(*Server)) (*Server, *net.UDPAddr) {
	t.Helper()
	dir := t.TempDir()
	writeTestCert(t, dir)
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	s, err := NewServer(Config{
		OriginURL: "http://127.0.0.1:1", InsecureListenAddr: "127.0.0.1:0", SecureListenAddr: "127.0.0.1:0", HTTP3ListenAddr: "127.0.0.1:0",
		FileDir: root, ServerCertFile: "cert.pem", ServerKeyFile: "key.pem",
	}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	s.SetServerID(7)
	var addr *net.UDPAddr
	s.SetCustomStreamListener(func(network, address string, logger *slog.Logger) (net.PacketConn, error) {
		pc, err := ListenObservedPacketConn(network, address, logger)
		if err != nil {
			return nil, err
		}
		addr = pc.LocalAddr().(*net.UDPAddr)
		return pc, nil
	})
	setup(s)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := s.Start(ctx); err != nil {
		t.Fatal(err)
	}
	return s, addr
}

// udpSwitch stands where the load balancer does: it passes one client's datagrams
// to a node, which the test may change, and those of that node back. onClient sees
// a datagram of the client before it is passed on, onBack one of the node.
type udpSwitch struct {
	addr string
	to   atomic.Pointer[net.UDPAddr]
}

func newUDPSwitch(t *testing.T, to *net.UDPAddr, onClient, onBack func(*udpSwitch, []byte)) *udpSwitch {
	t.Helper()
	lo := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
	front, err := net.ListenUDP("udp4", lo)
	if err != nil {
		t.Fatal(err)
	}
	back, err := net.ListenUDP("udp4", lo)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { front.Close(); back.Close() })
	w := &udpSwitch{addr: front.LocalAddr().String()}
	w.to.Store(to)
	var client atomic.Pointer[net.UDPAddr]
	go func() {
		b := make([]byte, 2048)
		for {
			n, from, err := front.ReadFromUDP(b)
			if err != nil {
				return
			}
			client.Store(from)
			if onClient != nil {
				onClient(w, b[:n])
			}
			back.WriteToUDP(b[:n], w.to.Load())
		}
	}()
	go func() {
		b := make([]byte, 2048)
		for {
			n, from, err := back.ReadFromUDP(b)
			if err != nil {
				return
			}
			if from.Port != w.to.Load().Port {
				continue // the node that is gone
			}
			if onBack != nil {
				onBack(w, b[:n])
			}
			front.WriteToUDP(b[:n], client.Load())
		}
	}()
	return w
}

// hasToken says whether a datagram starts with an Initial (version 1) with a token.
func hasToken(p []byte) bool {
	var h quicwire.LongHeader
	rest, err := h.Decode(p)
	if err != nil || h.FirstByte&0xf0 != 0xc0 || h.Version != uint32(quic.Version1) {
		return false
	}
	var f quicwire.InitialFields
	_, err = f.Decode(rest)
	return err == nil && f.TokenLen.Value() > 0
}

func quicDial(t *testing.T, addr string, conf *quic.Config) *quic.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	c, err := quic.DialAddr(ctx, addr, &tls.Config{ServerName: "edge.test", InsecureSkipVerify: true, NextProtos: []string{"h3"}}, conf)
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	t.Cleanup(func() { c.CloseWithError(0, "") })
	return c
}

func retries(s *Server) uint64 { return s.connStat.GetMetrics().QuicRetriesTotal }

var qlbKey = bytes.Repeat([]byte{0x42}, 16)

func withQUICLB(t *testing.T, s *Server, key []byte) {
	t.Helper()
	if err := s.SetQUICLBConfig(1, key); err != nil {
		t.Fatal(err)
	}
}

// The client of a server that is gone learns it from the next one with the same
// node key; not from one with another key, so a node that gets another node's
// packets cannot end its connections; and not at all without a key.
func TestStatelessResetAfterRestart(t *testing.T) {
	key, other := &NodeKey{1}, &NodeKey{2}
	for name, tc := range map[string]struct {
		before, after *NodeKey
		reset         bool
		answered      bool
	}{
		"same key":              {before: key, after: key, reset: true, answered: true},
		"another node's":        {before: key, after: other, answered: true},
		"no key":                {},
		"same QUIC-LB key only": {before: key},
	} {
		t.Run(name, func(t *testing.T) {
			node := func(k *NodeKey) *net.UDPAddr {
				_, addr := quicNode(t, func(s *Server) {
					withQUICLB(t, s, qlbKey)
					if k != nil {
						s.SetNodeKey(*k)
					}
				})
				return addr
			}
			first, second := node(tc.before), node(tc.after)
			var switched, answers atomic.Int32
			w := newUDPSwitch(t, first, nil, func(*udpSwitch, []byte) { answers.Add(switched.Load()) })
			// The first server confirms the handshake along with its token; a client that
			// does not know it is confirmed repeats that and not what it sends below.
			store := newTokenStore()
			c := quicDial(t, w.addr, &quic.Config{MaxIdleTimeout: 20 * time.Second, TokenStore: store})
			store.wait(t)
			str, err := c.OpenUniStream()
			if err != nil {
				t.Fatal(err)
			}
			w.to.Store(second)
			switched.Store(1)
			// As a request would be: quic-go answers no packet of 42 bytes or less, such
			// as a PING. It is sent again until it is acknowledged.
			str.Write(make([]byte, 200))
			wait := 1500 * time.Millisecond
			if tc.reset {
				wait = 10 * time.Second
			}
			select {
			case <-c.Context().Done():
			case <-time.After(wait):
			}
			var re *quic.StatelessResetError
			if got := errors.As(context.Cause(c.Context()), &re); got != tc.reset {
				t.Errorf("reset: %v (%v), want %v", got, context.Cause(c.Context()), tc.reset)
			}
			if got := answers.Load() > 0; got != tc.answered {
				t.Errorf("the second server answered: %v, want %v", got, tc.answered)
			}
		})
	}
}

// Below the limit no client is asked for its address; over it one is, and gets its
// connection with the token. The request log has one record of each.
func TestRetryOverTheLimit(t *testing.T) {
	sink := &handlerSink{}
	s, addr := quicNode(t, func(s *Server) {
		s.quicRetryLimits = quicRetryLimits{rate: 1e-9, burst: 1}
		s.SetRequestLog(sink, "t")
	})
	quicDial(t, addr.String(), nil).CloseWithError(0, "")
	if n := retries(s); n != 0 {
		t.Fatalf("%d Retries below the limit", n)
	}
	quicDial(t, addr.String(), nil).CloseWithError(0, "")
	if n := retries(s); n == 0 {
		t.Fatal("no Retry over the limit")
	}
	var conns []reqlog.Record
	for end := time.Now().Add(10 * time.Second); len(conns) < 2 && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		conns = nil
		sink.mu.Lock()
		for _, r := range sink.recs {
			if r.Kind == reqlog.KindConn && r.Conn.QUIC != nil {
				conns = append(conns, r)
			}
		}
		sink.mu.Unlock()
	}
	if len(conns) != 2 || conns[0].Conn.QUIC.Retry == conns[1].Conn.QUIC.Retry {
		t.Fatalf("want two records, one of them with a Retry: %+v", conns)
	}
}

// always asks every client without a valid token for its address.
var always = quicRetryLimits{rate: 1e-9, burst: 0}

// A token of one node is good at another with the same QUIC-LB key: that of a Retry
// (RFC 9000 section 8.1.2) and that for the next connection (section 8.1.3). With
// another key the latter is ignored.
func TestAddressTokensAcrossNodes(t *testing.T) {
	node := func(t *testing.T, key []byte, nodeKey NodeKey) (*Server, *net.UDPAddr) {
		return quicNode(t, func(s *Server) {
			s.quicRetryLimits = always
			s.SetNodeKey(nodeKey)
			if key != nil {
				withQUICLB(t, s, key)
			}
		})
	}
	t.Run("Retry", func(t *testing.T) {
		a, aAddr := node(t, qlbKey, NodeKey{1})
		b, bAddr := node(t, qlbKey, NodeKey{2})
		// Not at the Retry itself: a ClientHello takes two datagrams, and the second may
		// still be on its way then. It has no token, so either node here answers it with a
		// Retry.
		w := newUDPSwitch(t, aAddr, func(w *udpSwitch, p []byte) {
			if hasToken(p) {
				w.to.Store(bAddr)
			}
		}, nil)
		quicDial(t, w.addr, &quic.Config{Versions: []quic.Version{quic.Version1}})
		if w.to.Load() != bAddr {
			t.Error("the client sent no token, or the switch did not see it")
		}
		if ra, rb := retries(a), retries(b); ra == 0 || rb != 0 {
			t.Errorf("Retries: %d by the first node, %d by the second", ra, rb)
		}
	})
	for name, tc := range map[string]struct {
		keyA, keyB   []byte
		nodeA, nodeB NodeKey
		accepted     bool
	}{
		"same QUIC-LB key":             {keyA: qlbKey, keyB: qlbKey, nodeA: NodeKey{1}, nodeB: NodeKey{2}, accepted: true},
		"another QUIC-LB key":          {keyA: qlbKey, keyB: bytes.Repeat([]byte{0x43}, 16), nodeA: NodeKey{1}, nodeB: NodeKey{1}},
		"no QUIC-LB key, same node":    {nodeA: NodeKey{1}, nodeB: NodeKey{1}, accepted: true},
		"no QUIC-LB key, other node's": {nodeA: NodeKey{1}, nodeB: NodeKey{2}},
	} {
		t.Run("NEW_TOKEN "+name, func(t *testing.T) {
			_, aAddr := node(t, tc.keyA, tc.nodeA)
			b, bAddr := node(t, tc.keyB, tc.nodeB)
			store := newTokenStore()
			quicDial(t, aAddr.String(), &quic.Config{TokenStore: store})
			store.wait(t)
			quicDial(t, bAddr.String(), &quic.Config{TokenStore: store})
			if got := retries(b) == 0; got != tc.accepted {
				t.Errorf("token accepted: %v, want %v", got, tc.accepted)
			}
		})
	}
}

type tokenStore struct {
	quic.TokenStore
	got chan struct{}
}

func newTokenStore() *tokenStore {
	return &tokenStore{TokenStore: quic.NewLRUTokenStore(1, 4), got: make(chan struct{}, 16)}
}

func (s *tokenStore) wait(t *testing.T) {
	t.Helper()
	select {
	case <-s.got:
	case <-time.After(10 * time.Second):
		t.Fatal("the server gave no token")
	}
}

func (s *tokenStore) Put(key string, t *quic.ClientToken) {
	s.TokenStore.Put(key, t)
	s.got <- struct{}{}
}

// The node key is made once, private, and replaced when it is not usable.
func TestLoadNodeKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k")
	first, err := LoadNodeKey(path)
	if err != nil || first == (NodeKey{}) {
		t.Fatal(first, err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatal(fi, err)
	}
	if again, err := LoadNodeKey(path); err != nil || again != first {
		t.Fatalf("not the same key again (%v)", err)
	}
	last := first
	for name, spoil := range map[string]func() error{
		"open to others": func() error { return os.Chmod(path, 0o644) },
		"cut short":      func() error { return os.WriteFile(path, last[:31], 0o600) },
		"too long":       func() error { return os.WriteFile(path, append(last[:], 0), 0o600) },
	} {
		if err := spoil(); err != nil {
			t.Fatal(err)
		}
		k, err := LoadNodeKey(path)
		if err == nil || k == last || k == (NodeKey{}) {
			t.Errorf("%s: key replaced %v, error %v", name, k != last, err)
		}
		if again, err := LoadNodeKey(path); err != nil || again != k {
			t.Errorf("%s: the new key was not stored (%v)", name, err)
		}
		last = k
	}
	if k, err := LoadNodeKey(filepath.Join(t.TempDir(), "gone", "k")); err == nil || k == (NodeKey{}) {
		t.Errorf("no directory: want a usable key and an error, got %v", err)
	}
}

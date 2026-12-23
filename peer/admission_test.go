package peer

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/on-keyday/kscale/access"
	"github.com/on-keyday/objtrsf/objproto"
	"github.com/on-keyday/objtrsf/objproto/packet"
	"github.com/on-keyday/objtrsf/transport"
)

// admissionServer serves over an in-memory endpoint with an Authenticator that waits for the
// client's first message, as the CA handshake does, and then refuses it.
type admissionServer struct {
	t       *testing.T
	srv     *Server
	cli     objproto.Endpoint
	entered chan objproto.ConnectionID // connections that reached the Authenticator
}

func newAdmissionServer(t *testing.T, l AdmissionLimits, authTimeout time.Duration) *admissionServer {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	logger := slog.New(slog.DiscardHandler)
	srvEP, cliEP := transport.InMemoryPipeSession(logger)
	s := &admissionServer{t: t, cli: cliEP, entered: make(chan objproto.ConnectionID, 64)}
	s.srv = NewServer(srvEP, time.Second, access.NewContextCollector())
	s.srv.SetAdmissionLimits(l, logger)
	now := time.Now()
	s.srv.admission.now = func() time.Time { return now } // nobody is silent for long, however slow the host
	s.srv.SetAuthenticate(func(ctx context.Context, conn objproto.Connection) (access.UserContext, bool, error) {
		s.entered <- conn.ConnectionID()
		m, err := conn.ReceiveMessageTimeout(ctx, authTimeout)
		if err != nil {
			return nil, false, err
		}
		if string(m.Data) == "one-shot" {
			return nil, false, nil
		}
		return nil, false, errors.New("refused")
	})
	go s.srv.Serve(ctx, logger)
	return s
}

func (s *admissionServer) dial(addr string) objproto.Connection {
	s.t.Helper()
	cid, err := objproto.NewRandomConnectionID("mock", netip.MustParseAddrPort(addr))
	if err != nil {
		s.t.Fatal(err)
	}
	conn, err := objproto.DoECDHHandshake(s.t.Context(), s.cli, cid, ecdh.X25519(), packet.CommonKeyKind_Aes128Gcm)
	if err != nil {
		s.t.Fatal(err)
	}
	return conn
}

func (s *admissionServer) expectEntered(conn objproto.Connection) {
	s.t.Helper()
	select {
	case got := <-s.entered:
		if got != conn.ConnectionID() {
			s.t.Fatalf("%v reached the Authenticator, want %v", got, conn.ConnectionID())
		}
	case <-time.After(5 * time.Second):
		s.t.Fatalf("%v never reached the Authenticator", conn.ConnectionID())
	}
}

func (s *admissionServer) waitStats(want AdmissionStats) {
	s.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for s.srv.AdmissionStats() != want {
		if time.Now().After(deadline) {
			s.t.Fatalf("stats %+v, want %+v", s.srv.AdmissionStats(), want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// expectClosed waits until the server's endpoint has let go of conn.
func (s *admissionServer) expectClosed(conn objproto.Connection) {
	s.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, ok := s.srv.endpoint.GetConnection(conn.ConnectionID()); !ok {
			return
		}
		if time.Now().After(deadline) {
			s.t.Fatalf("%v still open on the server", conn.ConnectionID())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestAdmissionTotalLimit(t *testing.T) {
	s := newAdmissionServer(t, AdmissionLimits{Total: 2, PerSource: 2}, time.Minute)
	a := s.dial("192.0.2.1:1")
	s.expectEntered(a)
	b := s.dial("192.0.2.2:1")
	s.expectEntered(b)

	c := s.dial("192.0.2.3:1")
	s.waitStats(AdmissionStats{Waiting: 2, RefusedTotal: 1})
	s.expectClosed(c)
	if len(s.entered) != 0 {
		t.Fatal("the refused connection reached the Authenticator")
	}

	// A failed and a finished authentication each give their slot back.
	for i, end := range []struct {
		conn objproto.Connection
		msg  string
	}{{a, "bad"}, {b, "one-shot"}} {
		if _, _, err := end.conn.SendMessage([]byte(end.msg)); err != nil {
			t.Fatal(err)
		}
		s.waitStats(AdmissionStats{Waiting: 1, RefusedTotal: 1})
		s.expectEntered(s.dial(fmt.Sprintf("192.0.2.%d:1", 10+i)))
		s.waitStats(AdmissionStats{Waiting: 2, RefusedTotal: 1})
	}
}

func TestAdmissionTimeoutGivesTheSlotBack(t *testing.T) {
	s := newAdmissionServer(t, AdmissionLimits{Total: 1}, 100*time.Millisecond)
	s.expectEntered(s.dial("192.0.2.1:1"))
	s.waitStats(AdmissionStats{})
	s.expectEntered(s.dial("192.0.2.1:1"))
}

func TestAdmissionPerSourceLimit(t *testing.T) {
	s := newAdmissionServer(t, AdmissionLimits{Total: 10, PerSource: 2}, time.Minute)
	s.expectEntered(s.dial("[2001:db8:0:1::1]:1"))
	s.expectEntered(s.dial("[2001:db8:0:1::2]:1"))
	refused := s.dial("[2001:db8:0:1::3]:1") // the same /64
	s.waitStats(AdmissionStats{Waiting: 2, RefusedPerSource: 1})
	s.expectClosed(refused)
	s.expectEntered(s.dial("[2001:db8:0:2::1]:1"))
	s.expectEntered(s.dial("192.0.2.1:1"))
}

// An authenticated peer is not counted any more while it is served.
func TestAdmissionAuthenticatedIsNotCounted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	logger := slog.New(slog.DiscardHandler)
	srvEP, cliEP := transport.InMemoryPipeSession(logger)
	root := access.NewRootAuthority("example.test")
	leaf, err := root.CreateLeafDescendant(access.NewFullName([]string{"a"}), true)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(srvEP, time.Second, access.NewContextCollector())
	srv.SetAdmissionLimits(AdmissionLimits{Total: 1}, logger)
	srv.SetAuthenticate(func(ctx context.Context, conn objproto.Connection) (access.UserContext, bool, error) {
		return access.NewUserContext(leaf, nil), true, nil
	})
	peers := make(chan *Peer, 2)
	srv.SetOnPeer(func(p *Peer, _ access.UserContext) bool { peers <- p; return true })
	go srv.Serve(ctx, logger)
	s := &admissionServer{t: t, srv: srv, cli: cliEP}
	for range 2 {
		s.dial("192.0.2.1:1")
		select {
		case p := <-peers:
			defer p.Close()
		case <-time.After(5 * time.Second):
			t.Fatal("peer was not admitted")
		}
	}
	s.waitStats(AdmissionStats{})
}

// fakeConn is enough of a connection for the admission control itself.
type fakeConn struct {
	objproto.Connection
	cid    objproto.ConnectionID
	closed chan struct{}
	once   sync.Once
}

func newFakeConn(addr string) *fakeConn {
	return &fakeConn{cid: objproto.NewConnectionID("udp", netip.MustParseAddrPort(addr), 1), closed: make(chan struct{})}
}

func (c *fakeConn) ConnectionID() objproto.ConnectionID { return c.cid }
func (c *fakeConn) Close() error                        { c.once.Do(func() { close(c.closed) }); return nil }
func (c *fakeConn) ReceiveMessageContext(context.Context) (*objproto.Message, error) {
	return &objproto.Message{}, nil
}

func TestAdmissionEvictsTheLongestSilent(t *testing.T) {
	now := time.Now()
	var log bytes.Buffer
	a := newAdmission(AdmissionLimits{Total: 3, PerSource: 2}, slog.New(slog.NewTextHandler(&log, nil)))
	a.now = func() time.Time { return now }

	spoken := newFakeConn("192.0.2.1:1")
	ws := a.admit(spoken)
	if _, err := (waitingConn{spoken, ws}).ReceiveMessageContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	oldest, other := newFakeConn("192.0.2.2:1"), newFakeConn("192.0.2.3:1")
	wo := a.admit(oldest)
	if wo == nil || a.admit(other) == nil {
		t.Fatal("refused below the limits")
	}
	now = now.Add(silentGrace - 1)
	if a.admit(newFakeConn("192.0.2.4:1")) != nil {
		t.Fatal("admitted over the limit while nobody was silent for silentGrace")
	}
	now = now.Add(1)
	if a.admit(newFakeConn("192.0.2.4:1")) == nil {
		t.Fatal("refused though a connection was silent for silentGrace")
	}
	select {
	case <-oldest.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the longest silent connection was not closed")
	}
	// Its message arrives too late: the Authenticator must not act on it, nor may its
	// release give back a slot that is another's now.
	if _, err := (waitingConn{oldest, wo}).ReceiveMessageContext(t.Context()); !errors.Is(err, errEvicted) {
		t.Fatalf("receive on an evicted connection: %v, want errEvicted", err)
	}
	wo.release()
	want := AdmissionStats{Waiting: 3, RefusedTotal: 1, EvictedTotal: 1}
	if got := a.snapshot(); got != want {
		t.Fatalf("stats %+v, want %+v", got, want)
	}

	// At the limit of one source only that source's connections make room.
	same := newFakeConn("192.0.2.4:2")
	if a.admit(same) == nil { // evicts other: the total limit
		t.Fatal("refused though a connection was silent for silentGrace")
	}
	if a.admit(newFakeConn("192.0.2.4:3")) != nil {
		t.Fatal("admitted over the limit of the source")
	}
	now = now.Add(silentGrace)
	if a.admit(newFakeConn("192.0.2.4:3")) == nil {
		t.Fatal("refused though the source had a connection silent for silentGrace")
	}
	want = AdmissionStats{Waiting: 3, RefusedTotal: 1, EvictedTotal: 2, RefusedPerSource: 1, EvictedPerSource: 1}
	if got := a.snapshot(); got != want {
		t.Fatalf("stats %+v, want %+v", got, want)
	}
	select {
	case <-spoken.closed:
		t.Fatal("a connection that had spoken was evicted")
	default:
	}
	if n := strings.Count(log.String(), "\n"); n != 1 {
		t.Fatalf("%d log lines within admissionLogInterval, want 1:\n%s", n, log.String())
	}
}

func TestAdmissionForgetsSources(t *testing.T) {
	a := newAdmission(AdmissionLimits{}, slog.New(slog.DiscardHandler))
	if a.limits.Total != DefaultMaxUnauthenticated || a.limits.PerSource != DefaultMaxUnauthenticatedPerSource {
		t.Fatalf("limits %+v, want the defaults", a.limits)
	}
	for i := range 100 {
		w := a.admit(newFakeConn(fmt.Sprintf("192.0.2.%d:1", i)))
		w.release()
		w.release()
	}
	if len(a.perSource) != 0 || a.silent.Len() != 0 || a.snapshot() != (AdmissionStats{}) {
		t.Fatalf("left behind: %d sources, %d silent, %+v", len(a.perSource), a.silent.Len(), a.snapshot())
	}
}

// More refused connections than objproto's channel of new ones holds, while the endpoint
// hands them over with the lock held that Close needs: the accept loop has to keep reading.
func TestAdmissionRefusingDoesNotBlockAccept(t *testing.T) {
	block := make(chan struct{})
	a := newAdmission(AdmissionLimits{Total: 1}, slog.New(slog.DiscardHandler))
	a.admit(newFakeConn("192.0.2.1:1"))
	done := make(chan struct{})
	conns := make([]*blockingConn, 3000)
	go func() {
		defer close(done)
		for i := range conns {
			conns[i] = &blockingConn{fakeConn: newFakeConn("192.0.2.2:1"), block: block}
			a.admit(conns[i])
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("admit blocked on Close")
	}
	close(block)
	for _, c := range conns {
		select {
		case <-c.closed:
		case <-time.After(5 * time.Second):
			t.Fatal("a refused connection was never closed")
		}
	}
}

type blockingConn struct {
	*fakeConn
	block chan struct{}
}

func (c *blockingConn) Close() error { <-c.block; return c.fakeConn.Close() }

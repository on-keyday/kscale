package dataplane

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/on-keyday/kscale/ca"
	"github.com/on-keyday/kscale/ca/storage"
	"github.com/on-keyday/kscale/client"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	"github.com/on-keyday/kscale/rpc"
	"github.com/on-keyday/objtrsf/objproto"
	"github.com/on-keyday/objtrsf/transport"
)

// slowHooks takes the VIP slow only once released, and notes the order it took them in.
type slowHooks struct {
	nopHooks
	slow             netip.Addr
	entered, release chan struct{}

	mu    sync.Mutex
	taken []netip.Addr
}

func (h *slowHooks) UpdateVip(v netip.Addr, _ bool) error {
	if v == h.slow {
		close(h.entered)
		<-h.release
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.taken = append(h.taken, v)
	return nil
}

func (h *slowHooks) order() []netip.Addr {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.taken)
}

// startRunTest runs Run with hooks against a local control-plane endpoint. It returns the
// peers as each of the agent's connections is accepted; Run is stopped at the end of the
// test.
func startRunTest(t *testing.T, hooks Hooks) <-chan *peer.Peer {
	t.Helper()
	logger := slog.New(slog.DiscardHandler)
	caDir, secret := t.TempDir(), bytes.Repeat([]byte{7}, 32)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.Mkdir(filepath.Join(caDir, "storage"), 0o700))
	st, err := storage.NewDirStorage(filepath.Join(caDir, "storage"), time.Now, bytes.Clone(secret))
	must(err)
	_, priv, err := ed25519.GenerateKey(nil)
	must(err)
	c, err := ca.NewSelfSignedCA(priv, "Test CA", st, filepath.Join(caDir, "ca_state.dat"), bytes.Clone(secret))
	must(err)
	probe, err := net.ListenPacket("udp", "127.0.0.1:0")
	must(err)
	addr := probe.LocalAddr().(*net.UDPAddr).AddrPort()
	probe.Close()
	server, err := transport.UDPEndpoint(logger, addr, objproto.EndpointModeServer)
	must(err)
	conns := make(chan *peer.Peer, 16)
	go func() {
		for conn := range server.GetNewActiveConnectionChannel() {
			res, err := c.CAHandshake(t.Context(), logger, conn, "server", ca.EqualAppName, func(string) error { return nil })
			if err != nil || res.Certificate == nil {
				conn.Close() // the enrollment
				continue
			}
			conns <- peer.WrapAcceptedConn(t.Context(), conn, true, time.Second, nil, logger, nil)
		}
	}()
	cfg := Config{Addr: addr.String(), DataDir: t.TempDir(), Node: "n1", App: "test", Domain: "example.test", Hooks: hooks, PingInterval: time.Second}
	token, err := c.GenerateBootstrapToken(time.Minute, "test", ".test.dp.system.example.test", time.Hour)
	must(err)
	must(os.WriteFile(client.BootstrapTokenPath(cfg.DataDir, "test"), token, 0o600))
	ctx, cancel := context.WithCancel(t.Context())
	ended := make(chan error, 1)
	go func() { ended <- Run(ctx, cfg, logger) }()
	t.Cleanup(func() { cancel(); <-ended })
	return conns
}

// connected returns the peer of the agent's next connection.
func connected(t *testing.T, conns <-chan *peer.Peer) *peer.Peer {
	t.Helper()
	select {
	case p := <-conns:
		return p
	case <-time.After(30 * time.Second):
		t.Error("not connected")
		return nil
	}
}

// pushVIP sends an UpdateVip over p and returns the RPC's error.
func pushVIP(t *testing.T, p *peer.Peer, v netip.Addr) error {
	t.Helper()
	pctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	_, err := pb.NewDataplaneServiceClient(rpc.NewTrsfStreamSource(p.Streams(), slog.New(slog.DiscardHandler))).UpdateVip(pctx, &pb.DataplaneServiceUpdateVipRequest{Vip: v.String()})
	return err
}

// TestRunOldCallDoesNotOvertake: a call that the agent still works on when its connection
// is lost ends before one that comes on the next connection begins.
func TestRunOldCallDoesNotOvertake(t *testing.T) {
	older, newer := netip.MustParseAddr("203.0.113.10"), netip.MustParseAddr("203.0.113.11")
	hooks := &slowHooks{slow: older, entered: make(chan struct{}), release: make(chan struct{})}
	conns := startRunTest(t, hooks)

	first := connected(t, conns)
	if first == nil {
		return
	}
	go func() { _ = pushVIP(t, first, older) }()
	select {
	case <-hooks.entered:
	case <-time.After(20 * time.Second):
		t.Fatal("the first push did not arrive")
	}
	first.Close()
	pushed := make(chan error, 1)
	go func() {
		if p := connected(t, conns); p != nil {
			pushed <- pushVIP(t, p, newer)
		} else {
			pushed <- nil
		}
	}()
	select {
	case err := <-pushed: // while the older call still runs
		pushed <- err
	case <-time.After(reconnectDelay + 3*time.Second):
	}
	close(hooks.release)
	if err := <-pushed; err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); len(hooks.order()) < 2 && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}
	if got := hooks.order(); !slices.Equal(got, []netip.Addr{older, newer}) {
		t.Fatalf("taken in the order %v, sent in the order [%v %v]", got, older, newer)
	}
}

// TestRunOldCallSurvivesTwoReconnects: a call whose wait ran out at the reconnect after
// its own connection is waited for at the reconnect after that too: a push that arrives
// on the third connection does not overtake it.
func TestRunOldCallSurvivesTwoReconnects(t *testing.T) {
	older, newer2, newer3 := netip.MustParseAddr("203.0.113.10"), netip.MustParseAddr("203.0.113.11"), netip.MustParseAddr("203.0.113.12")
	hooks := &slowHooks{slow: older, entered: make(chan struct{}), release: make(chan struct{})}
	conns := startRunTest(t, hooks)

	first := connected(t, conns)
	if first == nil {
		return
	}
	go func() { _ = pushVIP(t, first, older) }()
	select {
	case <-hooks.entered:
	case <-time.After(20 * time.Second):
		t.Fatal("the first push did not arrive")
	}
	first.Close()
	// The older call is held through the whole wait after the first connection, so the
	// second connection is reached only when that wait ran out.
	second := connected(t, conns)
	if second == nil {
		return
	}
	if err := pushVIP(t, second, newer2); err != nil {
		t.Fatal(err)
	}
	// Release it after Run's reconnect delay for the second connection has passed but
	// before the carried-over wait could run out (oldCallsWait). Only a wait carried
	// over from the first connection holds the third connection until the call ends.
	go func() { time.Sleep(8 * time.Second); close(hooks.release) }()
	second.Close()
	third := connected(t, conns)
	if third == nil {
		return
	}
	if err := pushVIP(t, third, newer3); err != nil {
		t.Fatal(err)
	}
	got := hooks.order()
	iOld := slices.Index(got, older)
	if iOld < 0 || slices.Index(got, newer3) < iOld {
		t.Fatalf("taken in the order %v: the old call must end before the push on the third connection", got)
	}
}

// callsEnded is the channel waitCalls waits on for one connection: it closes once all the
// calls counted in calls have ended.
func callsEnded(calls *sync.WaitGroup) <-chan struct{} {
	ended := make(chan struct{})
	go func() {
		calls.Wait()
		close(ended)
	}()
	return ended
}

// TestWaitCalls: a call that hangs does not keep the node away for good, and a call left
// running when one wait ran out is waited for in the next round too.
func TestWaitCalls(t *testing.T) {
	var empty sync.WaitGroup
	if left := waitCalls(t.Context(), []<-chan struct{}{callsEnded(&empty)}, time.Minute); left != nil {
		t.Fatalf("%d channel left, want none", len(left))
	}

	var calls sync.WaitGroup
	calls.Add(1)
	ch := callsEnded(&calls)
	if left := waitCalls(t.Context(), []<-chan struct{}{ch}, 10*time.Millisecond); len(left) != 1 {
		t.Fatal("ended with a call running")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if left := waitCalls(ctx, []<-chan struct{}{ch}, time.Minute); len(left) != 1 {
		t.Fatal("ended with a call running, when stopped")
	}
	calls.Done()
	if left := waitCalls(t.Context(), []<-chan struct{}{ch}, time.Minute); left != nil {
		t.Fatal("not ended")
	}

	// The second round: the channel the first round left, beside one whose calls have
	// all ended. waitCalls must not return before the older call ends.
	start := time.Now()
	var older, done sync.WaitGroup
	older.Add(1)
	go func() {
		time.Sleep(300 * time.Millisecond)
		older.Done()
	}()
	left := waitCalls(t.Context(), []<-chan struct{}{callsEnded(&older)}, 10*time.Millisecond)
	if len(left) != 1 {
		t.Fatal("the wait ran out with no call running")
	}
	left = append(left, callsEnded(&done))
	if got := waitCalls(t.Context(), left, time.Minute); got != nil {
		t.Fatalf("%d channel left, want none", len(got))
	}
	if d := time.Since(start); d < 250*time.Millisecond {
		t.Fatalf("the second wait returned after %v: it did not wait for the call left by the first", d)
	}
}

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

// TestRunOldCallDoesNotOvertake: a call that the agent still works on when its connection
// is lost ends before one that comes on the next connection begins.
func TestRunOldCallDoesNotOvertake(t *testing.T) {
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

	older, newer := netip.MustParseAddr("203.0.113.10"), netip.MustParseAddr("203.0.113.11")
	hooks := &slowHooks{slow: older, entered: make(chan struct{}), release: make(chan struct{})}
	cfg := Config{Addr: addr.String(), DataDir: t.TempDir(), Node: "n1", App: "test", Domain: "example.test", Hooks: hooks, PingInterval: time.Second}
	token, err := c.GenerateBootstrapToken(time.Minute, "test", ".test.dp.system.example.test", time.Hour)
	must(err)
	must(os.WriteFile(client.BootstrapTokenPath(cfg.DataDir, "test"), token, 0o600))
	ctx, cancel := context.WithCancel(t.Context())
	ended := make(chan error, 1)
	go func() { ended <- Run(ctx, cfg, logger) }()
	defer func() { cancel(); <-ended }()

	push := func(p *peer.Peer, v netip.Addr) error {
		pctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		_, err := pb.NewDataplaneServiceClient(rpc.NewTrsfStreamSource(p.Streams(), logger)).UpdateVip(pctx, &pb.DataplaneServiceUpdateVipRequest{Vip: v.String()})
		return err
	}
	connected := func() *peer.Peer {
		select {
		case p := <-conns:
			return p
		case <-time.After(20 * time.Second):
			t.Error("not connected")
			return nil
		}
	}
	first := connected()
	if first == nil {
		return
	}
	go func() { _ = push(first, older) }()
	select {
	case <-hooks.entered:
	case <-time.After(20 * time.Second):
		t.Fatal("the first push did not arrive")
	}
	first.Close()
	pushed := make(chan error, 1)
	go func() {
		if p := connected(); p != nil {
			pushed <- push(p, newer)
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
	must(<-pushed)
	for deadline := time.Now().Add(5 * time.Second); len(hooks.order()) < 2 && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}
	if got := hooks.order(); !slices.Equal(got, []netip.Addr{older, newer}) {
		t.Fatalf("taken in the order %v, sent in the order [%v %v]", got, older, newer)
	}
}

// TestWaitCalls: a call that hangs does not keep the node away for good.
func TestWaitCalls(t *testing.T) {
	var calls sync.WaitGroup
	if !waitCalls(t.Context(), &calls, time.Minute) {
		t.Fatal("no call, and not ended")
	}
	calls.Add(1)
	if waitCalls(t.Context(), &calls, 10*time.Millisecond) {
		t.Fatal("ended with a call running")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if waitCalls(ctx, &calls, time.Minute) {
		t.Fatal("ended with a call running, when stopped")
	}
	calls.Done()
	if !waitCalls(t.Context(), &calls, time.Minute) {
		t.Fatal("not ended")
	}
}

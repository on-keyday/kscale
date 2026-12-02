package peer

import (
	"context"
	"crypto/ecdh"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/on-keyday/objtrsf/objproto"
	"github.com/on-keyday/objtrsf/objproto/packet"
	"github.com/on-keyday/objtrsf/transport"
)

// A peer that goes away with Close tells the other side (trsf close), which then
// tears its end down at once instead of after livenessTimeout.
func TestCloseTearsDownTheRemotePeer(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	logger := slog.New(slog.DiscardHandler)
	srvEP, cliEP := transport.InMemoryPipeSession(logger)

	accepted := make(chan *Peer, 1)
	go func() {
		conn := <-srvEP.GetNewActiveConnectionChannel()
		accepted <- WrapAcceptedConn(ctx, conn, true, time.Second, nil, logger, nil)
	}()
	cid, err := objproto.NewRandomConnectionID("mock", netip.MustParseAddrPort("127.0.0.1:8080"))
	if err != nil {
		t.Fatal(err)
	}
	conn, err := objproto.DoECDHHandshake(ctx, cliEP, cid, ecdh.P521(), packet.CommonKeyKind_Aes128Gcm)
	if err != nil {
		t.Fatal(err)
	}
	cli := WrapAcceptedConn(ctx, conn, false, time.Second, nil, logger, nil)
	var srv *Peer
	select {
	case srv = <-accepted:
	case <-time.After(5 * time.Second):
		t.Fatal("server never accepted")
	}

	cli.Close()
	select {
	case <-srv.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("server peer still up 5s after the client closed (it would wait for the liveness timeout)")
	}
	select {
	case <-cli.Done():
	case <-time.After(time.Second):
		t.Fatal("closing peer's own context not cancelled")
	}
}

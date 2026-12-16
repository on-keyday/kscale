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
	"github.com/on-keyday/objtrsf/trsf"
	"github.com/on-keyday/objtrsf/trsf/wire"
)

// The control plane closes a connection whose certificate stopped being valid from outside
// the Peer built on it (ca.SessionGuard holds only the objproto connection): a trsf close
// with the reason, then the objproto close. Both sides' peers must end.
func TestClosingTheConnectionEndsBothPeers(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	logger := slog.New(slog.DiscardHandler)
	srvEP, cliEP := transport.InMemoryPipeSession(logger)

	type accepted struct {
		conn objproto.Connection
		peer *Peer
	}
	acc := make(chan accepted, 1)
	go func() {
		conn := <-srvEP.GetNewActiveConnectionChannel()
		acc <- accepted{conn, WrapAcceptedConn(ctx, conn, true, time.Second, nil, logger, nil)}
	}()
	cid, err := objproto.NewRandomConnectionID("mock", netip.MustParseAddrPort("192.0.2.1:8080"))
	if err != nil {
		t.Fatal(err)
	}
	conn, err := objproto.DoECDHHandshake(ctx, cliEP, cid, ecdh.P521(), packet.CommonKeyKind_Aes128Gcm)
	if err != nil {
		t.Fatal(err)
	}
	cli := WrapAcceptedConn(ctx, conn, false, time.Second, nil, logger, nil)
	var srv accepted
	select {
	case srv = <-acc:
	case <-time.After(5 * time.Second):
		t.Fatal("server never accepted")
	}

	_ = trsf.SendCloseBody(srv.conn, wire.CloseStatus_Failed, []byte("certificate revoked"))
	srv.conn.Close()

	for name, done := range map[string]<-chan struct{}{
		"server connection": srv.peer.Connection().Done(),
		"server peer":       srv.peer.Done(),
		"client peer":       cli.Done(),
	} {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s still up 5s after the server closed the connection", name)
		}
	}
}

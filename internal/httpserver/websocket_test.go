package httpserver

import (
	"crypto/ecdh"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/on-keyday/objtrsf/objproto"
	"github.com/on-keyday/objtrsf/objproto/packet"
	"github.com/on-keyday/objtrsf/transport"
)

// The control plane's WebSocket transport: an upgraded connection outlives the timeouts.
func TestUpgradedConnectionOutlivesTheTimeouts(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	mux := http.NewServeMux()
	ep, err := transport.WebSocketEndpoint(mux, transport.WebSocketConfig{Logger: logger, Path: "/ws", Mode: objproto.EndpointModeServer})
	if err != nil {
		t.Fatal(err)
	}
	const short = 300 * time.Millisecond
	srv := New("", mux)
	srv.ReadHeaderTimeout, srv.IdleTimeout = short, short
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(lis)
	defer srv.Close()

	cli, err := transport.WebSocketEndpoint(nil, transport.WebSocketConfig{Logger: logger, Path: "/ws", Mode: objproto.EndpointModeClient})
	if err != nil {
		t.Fatal(err)
	}
	cid, err := objproto.NewRandomConnectionID("ws", netip.MustParseAddrPort(lis.Addr().String()))
	if err != nil {
		t.Fatal(err)
	}
	conn, err := objproto.DoECDHHandshake(t.Context(), cli, cid, ecdh.X25519(), packet.CommonKeyKind_Aes128Gcm)
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := ep.WaitNewActiveConnection(5 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(3 * short)
	if _, _, err := conn.SendMessage([]byte("still here")); err != nil {
		t.Fatal(err)
	}
	if _, err := accepted.ReceiveMessageTimeout(t.Context(), 5*time.Second); err != nil {
		t.Fatal(err)
	}
}

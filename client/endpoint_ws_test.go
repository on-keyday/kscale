package client

import (
	"crypto/ecdh"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/on-keyday/kscale/internal/demo"
	"github.com/on-keyday/objtrsf/objproto"
	"github.com/on-keyday/objtrsf/objproto/packet"
	"github.com/on-keyday/objtrsf/transport"
)

// TestWebSocketSlowUpgradeKeepsOneConnection: a ws client whose upgrade takes
// longer than the objproto handshake retransmit (333ms) ends up with one
// connection at the server, and that connection carries the client's data.
//
// Each retransmit that found no socket used to dial another one, and every socket
// that landed replaced the previous one in the client's map. The server answered
// each socket as a separate connection with its own keys; the client kept the keys
// of the first answer but sent on the last socket, so the server failed to decrypt
// everything it sent afterwards ("failed to decrypt application data") and tore
// the first connection down at its liveness timeout. Seen with the CLI reaching a
// slow control plane over ws: the mTLS handshake or the RPC after it timed out.
// The fix is in the transport (objtrsf: the first socket to land wins); this test
// keeps the dependency from going back below it.
func TestWebSocketSlowUpgradeKeepsOneConnection(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	mux := http.NewServeMux()
	srv, err := transport.WebSocketEndpoint(mux, transport.WebSocketConfig{Logger: logger, Path: demo.WebSocketPath, Mode: objproto.EndpointModeServer})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(1500 * time.Millisecond) // a slow front: several retransmits go out meanwhile
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)

	cid, cli, err := Endpoint(logger, "ws:"+ts.Listener.Addr().String()+"-*")
	if err != nil {
		t.Fatal(err)
	}
	priv, hs, err := objproto.NewECDHHandshake(ecdh.X25519(), packet.CommonKeyKind_Aes128Gcm)
	if err != nil {
		t.Fatal(err)
	}
	ch, err := cli.SendHandshake(cid, priv, hs)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := ch.WaitWithTimeout(t.Context(), 8*time.Second)
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	time.Sleep(2500 * time.Millisecond) // every retransmit's dial has landed by now

	conns := srv.(objproto.RawEndpoint).ListActiveConnections()
	if len(conns) != 1 {
		t.Fatalf("server holds %d connections for one client connection, want 1", len(conns))
	}
	if _, _, err := conn.SendMessage([]byte("ping")); err != nil {
		t.Fatalf("client send: %v", err)
	}
	if _, err := conns[0].ReceiveMessageTimeout(t.Context(), 2*time.Second); err != nil {
		t.Fatalf("server did not receive the client's message: %v", err)
	}
}

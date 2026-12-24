package dpfile

import (
	"log/slog"
	"net/netip"
	"strings"
	"testing"

	"github.com/on-keyday/kscale/access"
	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/peer"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/service/cplanefile"
	"github.com/on-keyday/objtrsf/objproto"
	"github.com/on-keyday/objtrsf/trsf"
)

// idleClient is a connection nothing is sent on.
type idleClient struct{ conn }

type conn = objproto.Connection

func (c idleClient) Connection() objproto.Connection { return c }
func (idleClient) Streams() trsf.Multiplexer         { return nil }
func (idleClient) ConnectionID() objproto.ConnectionID {
	return objproto.NewConnectionID("test", netip.AddrPort{}, 0)
}
func (idleClient) Done() <-chan struct{} { return nil }

// send and delete leave a file a declaration keeps on the node alone, however the node
// is named.
func TestDeclaredFileIsRefused(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	files, err := cplanefile.NewStore(t.TempDir(), cplanefile.Options{Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := files.Put("a", []byte("a1"), "test", cplanefile.PutCondition{}, nil); err != nil {
		t.Fatal(err)
	}
	const cn = "s1.l4lb.dp.example"
	b := dpbroker.New()
	b.Add("l4lb", peer.NewPeer(idleClient{}, access.NewContextCollector().CollectUser(access.NewUserContext(access.NewRootAuthority(cn), nil))))
	h := &Handlers{Broker: b, CplaneFiles: files, Logger: logger, Owner: func(commonName, file string) string {
		if commonName == cn && file == "a.bin" {
			return "node_file a"
		}
		return ""
	}}
	for _, node := range []string{cn, "s1", "l4lb/s1"} {
		if _, err := h.Send(t.Context(), &pbaccess.ResourceDpFileActionSendArgsDTO{CommonName: node, CplaneFile: "a", SaveAs: "a.bin"}); err == nil || !strings.Contains(err.Error(), "node_file a") {
			t.Errorf("send to %s: %v", node, err)
		}
		if _, err := h.Delete(t.Context(), &pbaccess.ResourceDpFileActionDeleteArgsDTO{CommonName: node, File: "a.bin"}); err == nil || !strings.Contains(err.Error(), "node_file a") {
			t.Errorf("delete on %s: %v", node, err)
		}
	}
}

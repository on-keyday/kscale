package acme

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/on-keyday/kscale/access"
	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/peer"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/objtrsf/objproto"
	"github.com/on-keyday/objtrsf/trsf"
)

// obtain and delete-cert leave a certificate edge_certificate manages alone.
func TestManagedCertificateIsRefused(t *testing.T) {
	h := &Handlers{ManagedBy: func(domains []string, caDirURL string) string {
		if len(domains) == 2 && caDirURL == "https://ca.example/dir" {
			return "site"
		}
		return ""
	}}
	const domain, dir = "example.com, www.example.com", "https://ca.example/dir"
	if _, err := h.Obtain(t.Context(), &pbaccess.ResourceAcmeActionObtainArgsDTO{Domain: domain, CaDirUrl: dir}); err == nil || !strings.Contains(err.Error(), "edge_certificate site") {
		t.Errorf("obtain: %v", err)
	}
	if _, err := h.DeleteCert(t.Context(), &pbaccess.ResourceAcmeActionDeleteCertArgsDTO{Domain: domain, CaDirUrl: dir}); err == nil || !strings.Contains(err.Error(), "edge_certificate site") {
		t.Errorf("delete-cert: %v", err)
	}
}

// idleClient is a connection nothing is sent on.
type idleClient struct{ conn }

type conn = objproto.Connection

func (c idleClient) Connection() objproto.Connection { return c }
func (idleClient) Streams() trsf.Multiplexer         { return nil }
func (idleClient) ConnectionID() objproto.ConnectionID {
	return objproto.NewConnectionID("test", netip.AddrPort{}, 0)
}
func (idleClient) Done() <-chan struct{} { return nil }

// obtain orders nothing when a declaration keeps one of its files on a node.
func TestObtainLeavesDeclaredFilesAlone(t *testing.T) {
	b := dpbroker.New()
	b.Add("popcache", peer.NewPeer(idleClient{}, access.NewContextCollector().CollectUser(access.NewUserContext(access.NewRootAuthority("p1.popcache.example"), nil))))
	h := &Handlers{Broker: b, FileOwner: func(cn, file string) string {
		if cn == "p1.popcache.example" && file == "wildcard.example.com.key" {
			return "node_file k"
		}
		return ""
	}}
	_, err := h.Obtain(t.Context(), &pbaccess.ResourceAcmeActionObtainArgsDTO{Domain: "*.example.com", CaDirUrl: "https://ca.example/dir"})
	if err == nil || !strings.Contains(err.Error(), "node_file k") {
		t.Errorf("obtain: %v", err)
	}
}

func TestIssuerNeedsDNSNode(t *testing.T) {
	if err := (&Issuer{Broker: dpbroker.New()}).Ready(); err == nil {
		t.Error("ready without a dns node")
	}
}

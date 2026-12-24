package dataplanenode

import (
	"context"
	"log/slog"
	"net/netip"
	"testing"

	"github.com/on-keyday/kscale/access"
	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/peer"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
	"github.com/on-keyday/objtrsf/objproto"
	"github.com/on-keyday/objtrsf/trsf"
)

// fakeConn is the minimum of objproto.Connection the broker touches (ID, Done).
type fakeConn struct {
	objproto.Connection
	done chan struct{}
}

func (c *fakeConn) ConnectionID() objproto.ConnectionID {
	return objproto.NewConnectionID("test", netip.AddrPort{}, 0)
}

var testConnID = objproto.NewConnectionID("test", netip.AddrPort{}, 0).String()

func (c *fakeConn) Done() <-chan struct{} { return c.done }

type fakeClient struct{ conn *fakeConn }

func (c fakeClient) Connection() objproto.Connection { return c.conn }
func (c fakeClient) Streams() trsf.Multiplexer       { return nil }

func connectedPeer(t *testing.T, cn string) *peer.Peer {
	fc := &fakeConn{done: make(chan struct{})}
	t.Cleanup(func() { close(fc.done) })
	policy := access.NewContextCollector().CollectUser(access.NewUserContext(access.NewRootAuthority(cn), nil))
	return peer.NewPeer(fakeClient{fc}, policy)
}

// TestSnapshotCarriesReportedBuild: a node that reported its build shows it; a
// connected node that reported none (an older agent, or no stat yet) and a
// declared-but-unconnected node show an empty revision — unknown.
func TestSnapshotCarriesReportedBuild(t *testing.T) {
	const (
		reported = "s1.popcache.dp.system.kscale.local"
		silent   = "s2.popcache.dp.system.kscale.local"
		offline  = "s3.popcache.dp.system.kscale.local"
	)
	b := dpbroker.New()
	b.Add("popcache", connectedPeer(t, reported))
	b.Add("popcache", connectedPeer(t, silent))
	h := &Handlers{
		Broker: b,
		Logger: slog.Default(),
		Build: func(cn, connID string) *pbstat.BuildStat {
			if connID != testConnID {
				t.Errorf("Build asked for connection %q, want the node's %q", connID, testConnID)
			}
			if cn == reported {
				return &pbstat.BuildStat{Revision: "0123abcd", VcsTime: "2026-12-01T00:00:00Z", Modified: true, GoVersion: "go1.26.4"}
			}
			return nil
		},
		ContainerRuntime: func(cn, connID string) []string {
			if cn == reported && connID == testConnID {
				return []string{"containerd 2.1.0", "runc 1.3.3"}
			}
			return nil
		},
		ExpectedNodes: func() map[string]string {
			return map[string]string{reported: "popcache", silent: "popcache", offline: "popcache"}
		},
	}
	resp, err := h.List(context.Background(), &pbaccess.ResourceDataplaneNodeActionListArgsDTO{})
	if err != nil {
		t.Fatal(err)
	}
	rows := map[string]*pbaccess.ResourceDataplaneNodeActionGetResponseDTO{}
	for _, it := range resp.Items {
		rows[it.CommonName] = it
	}
	if len(rows) != 3 {
		t.Fatalf("rows = %+v", resp.Items)
	}
	if r := rows[reported]; r.Revision != "0123abcd" || r.RevisionTime != "2026-12-01T00:00:00Z" || !r.Modified || r.GoVersion != "go1.26.4" {
		t.Fatalf("reported node row = %+v", r)
	}
	for _, cn := range []string{silent, offline} {
		if r := rows[cn]; r.Revision != "" || r.RevisionTime != "" || r.Modified || r.GoVersion != "" {
			t.Fatalf("%s: want unknown build, got %+v", cn, r)
		}
	}

	got, err := h.Get(context.Background(), &pbaccess.ResourceDataplaneNodeActionGetArgsDTO{CommonName: reported})
	if err != nil || got.Revision != "0123abcd" || got.GoVersion != "go1.26.4" || len(got.ContainerRuntime) != 2 {
		t.Fatalf("Get = %+v, %v", got, err)
	}
	// watch sends the same row.
	if w := watchRow(got); w.Revision != got.Revision || w.RevisionTime != got.RevisionTime || w.Modified != got.Modified || w.GoVersion != got.GoVersion || len(w.ContainerRuntime) != 2 || w.ConnectionId != got.ConnectionId {
		t.Fatalf("watch row %+v differs from get row %+v", w, got)
	}

	// No Build hook at all: every row is unknown, nothing panics.
	h.Build = nil
	resp, err = h.List(context.Background(), &pbaccess.ResourceDataplaneNodeActionListArgsDTO{})
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range resp.Items {
		if it.Revision != "" {
			t.Fatalf("no hook: %+v", it)
		}
	}
}

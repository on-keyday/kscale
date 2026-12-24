package reconcile

import (
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/on-keyday/kscale/dataplane"
	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/geoloc/geoloctest"
	"github.com/on-keyday/kscale/popcache/cache"
	"github.com/on-keyday/kscale/popcache/control"
	"github.com/on-keyday/kscale/popcache/reqlog"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	"github.com/on-keyday/kscale/rpc"
	"github.com/on-keyday/kscale/service/cplanefile"
	"github.com/on-keyday/kscale/service/edgecertificate"
	"github.com/on-keyday/kscale/service/nodefile"
)

type requestSink chan reqlog.Record

func (s requestSink) Write(r reqlog.Record) {
	if r.Kind == "" {
		s <- r
	}
}

// TestNodeFileDeliversGeoipDatabases takes the way docs/geoloc.md describes, from
// the control plane's file store over the transport into a serving popcache: files as
// large as the real ones arrive, and the request log resolves addresses with them,
// and with their next version, without a restart.
func TestNodeFileDeliversGeoipDatabases(t *testing.T) {
	const (
		asnFile, cityFile = "GeoLite2-ASN.mmdb", "GeoLite2-City.mmdb"
		asnSize           = 12 << 20
		// The largest upload a control plane with default flags takes. GeoLite2-City
		// was 62 MB before its repackaging in October 2026 and 50 MB after it.
		citySize = cplanefile.DefaultMaxFileBytes
	)
	ctx, logger := t.Context(), slog.New(slog.DiscardHandler)

	// The node: popcacheagent's controller behind the DataplaneService it serves.
	dir := t.TempDir()
	files := filepath.Join(dir, "dp_files")
	if err := os.MkdirAll(files, 0o755); err != nil {
		t.Fatal(err)
	}
	ctrl, err := control.New(logger, files, cache.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	sink := make(requestSink, 16)
	ctrl.Server().SetRequestLog(sink, "s1")
	origin := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(origin.Close)
	if err := ctrl.SetOrigin(origin.URL); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	ctrl.SetHttpPort(uint16(port))
	if err := ctrl.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ctrl.Stop() })
	geo := func() reqlog.Geo {
		t.Helper()
		var err error
		for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			var resp *http.Response
			if resp, err = http.Get(fmt.Sprintf("http://127.0.0.1:%d/", port)); err != nil {
				continue // the listener is not up yet
			}
			resp.Body.Close()
			select {
			case r := <-sink:
				if r.Geo == nil {
					return reqlog.Geo{}
				}
				return *r.Geo
			case <-time.After(10 * time.Second):
				t.Fatal("the request was not logged")
			}
		}
		t.Fatal(err)
		panic("unreachable")
	}
	if got := geo(); got != (reqlog.Geo{}) {
		t.Fatalf("geo without databases = %+v", got)
	}

	// The control plane.
	b, status, store := dpbroker.New(), NewStatus(), nodefile.New()
	cp, err := cplanefile.NewStore(t.TempDir(), cplanefile.Options{Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	NodeFile(ctx, store, edgecertificate.New(), b, cp, status, logger, fileTimes(time.Hour))
	const cn = "s1.popcache.dp.system.kscale.local"
	node := dataplane.NewDetached(ctx, dataplane.Config{DataDir: dir, App: "popcache", Hooks: ctrl}, logger)
	servePeer(t, b, "popcache", cn, func(mgr *rpc.RPCManager) { pb.RegisterDataplaneServiceServer(mgr, node) })

	upload := func(name string, content []byte) {
		t.Helper()
		if _, err := cp.Put(name, content, "test", cplanefile.PutCondition{}, nil); err != nil {
			t.Fatal(err)
		}
		if errs := status.ErrorsForNode(cn); len(errs) != 0 {
			t.Fatalf("after the upload of %s: %v", name, errs)
		}
	}
	built := time.Unix(1_790_000_000, 0)
	upload(asnFile, geoloctest.Pad(t, geoloctest.ASN(t, built, 64500, "One"), asnSize))
	upload(cityFile, geoloctest.Pad(t, geoloctest.City(t, built, "JP", "Tokyo"), citySize))
	applyNodeFile(t, store, "geoloc-asn", "popcache/*", asnFile, asnFile)
	applyNodeFile(t, store, "geoloc-city", "popcache/*", cityFile, cityFile)
	if errs := status.ErrorsForNode(cn); len(errs) != 0 {
		t.Fatal(errs)
	}
	for name, size := range map[string]int64{asnFile: asnSize, cityFile: citySize} {
		if fi, err := os.Stat(filepath.Join(files, name)); err != nil || fi.Size() != size {
			t.Fatalf("%s on the node: %v, %v; want %d bytes", name, fi, err, size)
		}
	}
	if got, want := geo(), (reqlog.Geo{ASN: 64500, Org: "One", Country: "JP", City: "Tokyo"}); got != want {
		t.Fatalf("geo = %+v, want %+v", got, want)
	}

	upload(cityFile, geoloctest.City(t, built.Add(time.Hour), "US", "Boston"))
	next := reqlog.Geo{ASN: 64500, Org: "One", Country: "US", City: "Boston"}
	if got := geo(); got != next {
		t.Fatalf("geo after the update = %+v, want %+v", got, next)
	}
	upload(cityFile, []byte("not a database"))
	if got := geo(); got != next {
		t.Fatalf("geo after a damaged file = %+v, want %+v", got, next)
	}
}

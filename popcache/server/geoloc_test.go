package server

import (
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	geoip2 "github.com/oschwald/geoip2-golang/v2"

	"github.com/on-keyday/kscale/geoloc"
	"github.com/on-keyday/kscale/geoloc/geoloctest"
	"github.com/on-keyday/kscale/popcache/edge"
)

func TestGeoInfoFrom(t *testing.T) {
	loc := &geoloc.Location{
		ASN: &geoip2.ASN{
			AutonomousSystemNumber:       64500,
			AutonomousSystemOrganization: "TestNet",
		},
		City: &geoip2.City{
			Country: geoip2.CountryRecord{ISOCode: "JP"},
			City:    geoip2.CityRecord{Names: geoip2.Names{English: "Tokyo"}},
		},
	}
	got := geoInfoFrom(loc)
	if got.ASN != 64500 || got.ASNOrg != "TestNet" || got.Country != "JP" || got.City != "Tokyo" {
		t.Fatalf("geoInfoFrom = %+v, want {ASN:64500 ASNOrg:TestNet Country:JP City:Tokyo}", got)
	}
}

func TestGeoInfoFromPartial(t *testing.T) {
	// A location with no ASN/City records maps to zero values, not a panic.
	got := geoInfoFrom(&geoloc.Location{})
	if got.ASN != 0 || got.ASNOrg != "" || got.Country != "" || got.City != "" {
		t.Fatalf("geoInfoFrom(empty) = %+v, want all-zero", got)
	}
}

// geoFiles is a node's file store with the locator that reads it.
type geoFiles struct {
	t   *testing.T
	dir string
	*geoLocator
}

func newGeoFiles(t *testing.T) *geoFiles {
	f := &geoFiles{t: t, dir: t.TempDir()}
	f.restart()
	return f
}

func (f *geoFiles) restart() {
	f.t.Helper()
	root, err := os.OpenRoot(f.dir)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { root.Close() })
	f.geoLocator = newGeoLocator(root, slog.New(slog.DiscardHandler))
}

// receive replaces a file as the file plane does.
func (f *geoFiles) receive(name string, data []byte) {
	f.t.Helper()
	path := filepath.Join(f.dir, name)
	if err := os.WriteFile(path+".tmp", data, 0o644); err != nil {
		f.t.Fatal(err)
	}
	if err := os.Rename(path+".tmp", path); err != nil {
		f.t.Fatal(err)
	}
	f.fileReceived(name)
}

func (f *geoFiles) want(want *edge.GeoInfo) {
	f.t.Helper()
	got, err := f.Lookup(netip.MustParseAddr(geoloctest.Addr))
	if err != nil {
		f.t.Fatal(err)
	}
	if (got == nil) != (want == nil) || got != nil && *got != *want {
		f.t.Fatalf("Lookup = %+v, want %+v", got, want)
	}
}

func TestGeoLocatorFollowsTheFiles(t *testing.T) {
	built := time.Unix(1_790_000_000, 0)
	f := newGeoFiles(t)
	f.want(nil)
	if a, c := f.asn.buildEpoch(), f.city.buildEpoch(); a != 0 || c != 0 {
		t.Fatalf("build epochs without databases = %d, %d", a, c)
	}

	// Each database works without the other.
	f.receive(geolocASNFile, geoloctest.ASN(t, built, 64500, "One"))
	f.want(&edge.GeoInfo{ASN: 64500, ASNOrg: "One"})
	f.receive(geolocCityFile, geoloctest.City(t, built, "JP", "Tokyo"))
	f.want(&edge.GeoInfo{ASN: 64500, ASNOrg: "One", Country: "JP", City: "Tokyo"})

	if got, err := f.Lookup(netip.MustParseAddr("198.51.100.1")); got != nil || err != nil {
		t.Errorf("Lookup of an unknown address = %+v, %v; want nothing", got, err)
	}

	// The same content again is not loaded again.
	loaded := f.asn.current.Load()
	f.receive(geolocASNFile, geoloctest.ASN(t, built, 64500, "One"))
	if f.asn.current.Load() != loaded {
		t.Error("an unchanged database was loaded again")
	}

	f.receive(geolocASNFile, geoloctest.ASN(t, built.Add(time.Hour), 64501, "Two"))
	after := &edge.GeoInfo{ASN: 64501, ASNOrg: "Two", Country: "JP", City: "Tokyo"}
	f.want(after)
	if got := f.asn.buildEpoch(); got != uint64(built.Unix())+3600 {
		t.Errorf("build epoch = %d after the update", got)
	}

	// Files that do not load, or are another database, change nothing.
	city := geoloctest.City(t, built, "US", "Boston")
	for _, bad := range [][]byte{nil, []byte("not a database"), city[:len(city)/2], geoloctest.ASN(t, built, 1, "x")} {
		f.receive(geolocCityFile, bad)
		f.want(after)
	}

	// After a restart the damaged file leaves its half of the answer empty.
	f.restart()
	f.want(&edge.GeoInfo{ASN: 64501, ASNOrg: "Two"})
	f.receive(geolocCityFile, city)
	f.want(&edge.GeoInfo{ASN: 64501, ASNOrg: "Two", Country: "US", City: "Boston"})
}

// A good file that could not be read is loaded later without anybody sending it again;
// one whose content is bad is not tried again.
func TestGeoLocatorRetriesAFailedRead(t *testing.T) {
	f := newGeoFiles(t)
	f.asn.retryFirst, f.asn.retryMax = 10*time.Millisecond, 20*time.Millisecond
	path := filepath.Join(f.dir, geolocASNFile)
	if err := os.Mkdir(path, 0o755); err != nil { // opens, but does not read
		t.Fatal(err)
	}
	f.fileReceived(geolocASNFile)
	f.want(nil)
	time.Sleep(50 * time.Millisecond) // more than one retry fails
	if err := os.WriteFile(path+".tmp", geoloctest.ASN(t, time.Unix(1, 0), 64500, "One"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.asn.mu.Lock() // no retry between the two: without a file there is nothing to retry
	err := errors.Join(os.Remove(path), os.Rename(path+".tmp", path))
	f.asn.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	pending := func() bool { f.asn.mu.Lock(); defer f.asn.mu.Unlock(); return f.asn.retry != nil }
	for end := time.Now().Add(10 * time.Second); f.asn.current.Load() == nil; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("not loaded by a retry")
		}
	}
	f.want(&edge.GeoInfo{ASN: 64500, ASNOrg: "One"})
	if pending() {
		t.Error("a retry is pending after the load")
	}
	f.receive(geolocASNFile, []byte("not a database"))
	if pending() {
		t.Error("a retry is pending for a damaged file")
	}
}

// The waits start over once the unreadable file is gone.
func TestGeoLocatorRetryWaitStartsOver(t *testing.T) {
	f := newGeoFiles(t)
	path := filepath.Join(f.dir, geolocASNFile)
	wait := func() time.Duration { f.asn.mu.Lock(); defer f.asn.mu.Unlock(); return f.asn.wait }
	fail := func(want time.Duration) {
		t.Helper()
		f.fileReceived(geolocASNFile)
		if got := wait(); got != want {
			t.Fatalf("waits %v, want %v", got, want)
		}
	}
	mkdir := func() {
		t.Helper()
		if err := os.Mkdir(path, 0o755); err != nil { // opens, but does not read
			t.Fatal(err)
		}
	}
	mkdir()
	fail(geolocRetryFirst)
	fail(2 * geolocRetryFirst)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	fail(0)
	mkdir()
	fail(geolocRetryFirst)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	fail(0) // leaves no timer behind
}

// Requests look addresses up while databases are replaced (run with -race).
func TestGeoLocatorReloadUnderLookups(t *testing.T) {
	f := newGeoFiles(t)
	versions := [][]byte{geoloctest.ASN(t, time.Unix(1, 0), 64500, "One"), geoloctest.ASN(t, time.Unix(2, 0), 64501, "Two")}
	f.receive(geolocASNFile, versions[0])
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				got, err := f.Lookup(netip.MustParseAddr(geoloctest.Addr))
				if err != nil || got == nil || (*got != edge.GeoInfo{ASN: 64500, ASNOrg: "One"} && *got != edge.GeoInfo{ASN: 64501, ASNOrg: "Two"}) {
					t.Errorf("Lookup = %+v, %v", got, err)
					return
				}
			}
		})
	}
	for i := range 50 {
		f.receive(geolocASNFile, versions[(i+1)%2])
	}
	close(stop)
	wg.Wait()
}

func TestGeolocMetrics(t *testing.T) {
	dir := t.TempDir()
	for name, data := range map[string][]byte{
		geolocASNFile:  geoloctest.ASN(t, time.Unix(100, 0), 64500, "One"),
		geolocCityFile: geoloctest.City(t, time.Unix(200, 0), "JP", "Tokyo"),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	s, err := NewServer(Config{OriginURL: "http://127.0.0.1:1", FileDir: root}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	s.syncGeolocMetrics()
	if m := s.connStat.GetMetrics(); m.GeolocAsnBuildTimestamp != 100 || m.GeolocCityBuildTimestamp != 200 {
		t.Errorf("build timestamps = %d, %d; want 100, 200", m.GeolocAsnBuildTimestamp, m.GeolocCityBuildTimestamp)
	}
}

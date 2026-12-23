package geoloc

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/maxmind/mmdbwriter"
	"github.com/maxmind/mmdbwriter/mmdbtype"
	"github.com/oschwald/maxminddb-golang/v2"

	"github.com/on-keyday/kscale/geoloc/geoloctest"
)

var built = time.Unix(1_790_000_000, 0)

func TestOpen(t *testing.T) {
	asn, err := OpenASN(geoloctest.ASN(t, built, 64500, "TestNet"))
	if err != nil {
		t.Fatal(err)
	}
	if !asn.BuildTime().Equal(built) {
		t.Errorf("BuildTime = %v, want %v", asn.BuildTime(), built)
	}
	rec, err := asn.Lookup(netip.MustParseAddr(geoloctest.Addr))
	if err != nil || rec.AutonomousSystemNumber != 64500 {
		t.Errorf("Lookup = %+v, %v", rec, err)
	}
	if rec, err := asn.Lookup(netip.MustParseAddr("198.51.100.1")); err != nil || rec.AutonomousSystemNumber != 0 {
		t.Errorf("Lookup of an unknown address = %+v, %v; want an empty record", rec, err)
	}
	if _, err := OpenCity(geoloctest.City(t, built, "JP", "Tokyo")); err != nil {
		t.Error(err)
	}
}

func TestOpenRefuses(t *testing.T) {
	asn := geoloctest.ASN(t, built, 64500, "TestNet")
	// The metadata is at the end and intact: opening alone does not notice these.
	record := bytes.Clone(asn)
	i := bytes.Index(record, []byte("TestNet"))
	record[i-1] = 0xff // the string's control byte: now a type or length that does not fit
	tree := bytes.Clone(asn)
	for i := range 60 {
		tree[i] = 0xfe
	}
	// Every node's two records lead to the next node: 2^128 paths.
	fanOut := func(last func(n uint, offset uintptr) uint) []byte {
		r, err := maxminddb.OpenBytes(asn)
		if err != nil {
			t.Fatal(err)
		}
		n := r.Metadata.NodeCount
		if n < 128 {
			t.Fatalf("the test database has only %d nodes", n)
		}
		out := bytes.Clone(asn)
		for i := range uint(128) {
			to := i + 1
			if i == 127 {
				to = last(n, r.Lookup(netip.MustParseAddr(geoloctest.Addr)).Offset())
			}
			rec := []byte{byte(to >> 16), byte(to >> 8), byte(to)}
			copy(out[6*i:], rec)
			copy(out[6*i+3:], rec)
		}
		return out
	}
	empty, err := mmdbwriter.New(mmdbwriter.Options{DatabaseType: "GeoLite2-ASN", RecordSize: 24})
	if err != nil {
		t.Fatal(err)
	}
	var none bytes.Buffer
	if _, err := empty.WriteTo(&none); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{
		"nothing":             nil,
		"not a mmdb":          []byte("<html>not found</html>"),
		"cut short":           asn[:len(asn)/2],
		"bad record":          record,
		"bad tree":            tree,
		"other type":          geoloctest.City(t, built, "JP", "Tokyo"),
		"no addresses":        none.Bytes(),
		"fan-out to a record": fanOut(func(n uint, offset uintptr) uint { return n + 16 + uint(offset) }),
		"fan-out to nothing":  fanOut(func(n uint, _ uintptr) uint { return n }),
	} {
		if db, err := OpenASN(data); err == nil || db != nil {
			t.Errorf("%s: OpenASN = %v, %v; want an error", name, db, err)
		}
	}
}

// BenchmarkOpenCity opens a database with as many networks and distinct records as
// make it about as large as GeoLite2-City.
func BenchmarkOpenCity(b *testing.B) {
	w, err := mmdbwriter.New(mmdbwriter.Options{DatabaseType: "GeoLite2-City", RecordSize: 28, IncludeReservedNetworks: true})
	if err != nil {
		b.Fatal(err)
	}
	for i := range uint32(3_000_000) {
		ip := make(net.IP, 4)
		binary.BigEndian.PutUint32(ip, 0x01000000+i<<8)
		n := mmdbtype.Uint32(i % 300_000)
		if err := w.Insert(&net.IPNet{IP: ip, Mask: net.CIDRMask(24, 32)}, mmdbtype.Map{
			"country":  mmdbtype.Map{"iso_code": mmdbtype.String("JP"), "geoname_id": n},
			"location": mmdbtype.Map{"latitude": mmdbtype.Float64(float64(n) / 1e4), "longitude": mmdbtype.Float64(float64(n) / 3e4), "time_zone": mmdbtype.String("Asia/Tokyo")},
			"city":     mmdbtype.Map{"geoname_id": n, "names": mmdbtype.Map{"en": mmdbtype.String("Tokyo")}},
		}); err != nil {
			b.Fatal(err)
		}
	}
	var buf bytes.Buffer
	if _, err := w.WriteTo(&buf); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := OpenCity(buf.Bytes()); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportMetric(float64(buf.Len()), "file-bytes")
}

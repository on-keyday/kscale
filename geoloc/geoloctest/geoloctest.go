// Package geoloctest builds small geoip databases for tests.
package geoloctest

import (
	"bytes"
	"net"
	"testing"
	"time"

	"github.com/maxmind/mmdbwriter"
	"github.com/maxmind/mmdbwriter/mmdbtype"
)

// Addr is an address the databases know; they know 127.0.0.1 too, so that a test
// can also send a request from a known address.
const Addr = "203.0.113.1"

var networks = []string{"203.0.113.0/24", "127.0.0.0/8"}

// ASN is a GeoLite2-ASN database that puts Addr in the given AS.
func ASN(t testing.TB, built time.Time, number uint32, org string) []byte {
	return build(t, "GeoLite2-ASN", built, mmdbtype.Map{
		"autonomous_system_number":       mmdbtype.Uint32(number),
		"autonomous_system_organization": mmdbtype.String(org),
	})
}

// City is a GeoLite2-City database that puts Addr in the given place.
func City(t testing.TB, built time.Time, country, city string) []byte {
	return build(t, "GeoLite2-City", built, mmdbtype.Map{
		"country": mmdbtype.Map{"iso_code": mmdbtype.String(country)},
		"city":    mmdbtype.Map{"names": mmdbtype.Map{"en": mmdbtype.String(city)}},
	})
}

func build(t testing.TB, dbType string, built time.Time, rec mmdbtype.Map) []byte {
	t.Helper()
	w, err := mmdbwriter.New(mmdbwriter.Options{
		DatabaseType: dbType, BuildEpoch: built.Unix(), RecordSize: 24,
		Description: map[string]string{"en": "test"}, IncludeReservedNetworks: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range networks {
		_, network, err := net.ParseCIDR(n)
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Insert(network, rec); err != nil {
			t.Fatal(err)
		}
	}
	var buf bytes.Buffer
	if _, err := w.WriteTo(&buf); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// Pad makes a database size bytes long. It answers as before: the added bytes
// belong to no record.
func Pad(t testing.TB, db []byte, size int) []byte {
	t.Helper()
	meta := bytes.LastIndex(db, []byte("\xab\xcd\xefMaxMind.com"))
	if meta < 0 || size < len(db) {
		t.Fatalf("cannot pad %d bytes to %d (metadata at %d)", len(db), size, meta)
	}
	out := make([]byte, size)
	copy(out, db[:meta])
	copy(out[size-(len(db)-meta):], db[meta:])
	return out
}

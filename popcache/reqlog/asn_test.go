package reqlog

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

const asnFixture = "1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARENET\n" +
	"1.0.1.0\t1.0.3.255\t0\tNone\tNot routed\n" +
	"203.0.113.0\t203.0.113.255\t64500\tJP\tEXAMPLE-NET with\ttab\n" +
	"2001:db8::\t2001:db8:ffff:ffff:ffff:ffff:ffff:ffff\t64501\tDE\tEXAMPLE6\n" +
	"garbage line\n"

// iptoasn rows: unrouted ranges (AS 0) and unreadable lines are skipped; the
// description may itself contain tabs.
func TestParseASNRanges(t *testing.T) {
	rows, err := parseASNRanges(strings.NewReader(asnFixture))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 {
		t.Fatalf("rows %+v", rows)
	}
	if rows[1].asn != 64500 || rows[1].country != "JP" || rows[1].org != "EXAMPLE-NET with\ttab" {
		t.Fatalf("row %+v", rows[1])
	}
}

// Reloading replaces the whole table; asn_of finds IPv4 and IPv6 addresses and
// nothing outside any range.
func TestReloadASNAndLookup(t *testing.T) {
	wdsn, rdsn := os.Getenv("REQLOG_TEST_WRITER_DSN"), os.Getenv("REQLOG_TEST_READER_DSN")
	if wdsn == "" || rdsn == "" {
		t.Skip("REQLOG_TEST_WRITER_DSN / REQLOG_TEST_READER_DSN not set")
	}
	ctx := context.Background()
	ins, err := NewPgInserter(ctx, wdsn)
	if err != nil {
		t.Fatal(err)
	}
	defer ins.Close()
	if _, err := ins.ReloadASN(ctx, strings.NewReader("198.51.100.0\t198.51.100.255\t1\tXX\tSTALE\n")); err != nil {
		t.Fatal(err)
	}
	n, err := ins.ReloadASN(ctx, strings.NewReader(asnFixture))
	if err != nil || n != 3 {
		t.Fatalf("reload: %d, %v", n, err)
	}
	rd, err := pgx.Connect(ctx, rdsn)
	if err != nil {
		t.Fatal(err)
	}
	defer rd.Close(ctx)
	lookup := func(ip string) (int64, string) {
		var asn *int64
		var org *string
		if err := rd.QueryRow(ctx, `SELECT asn, org FROM reqlog.asn_of($1::inet)`, ip).Scan(&asn, &org); err != nil {
			t.Fatalf("asn_of(%s): %v", ip, err)
		}
		if asn == nil {
			return 0, ""
		}
		return *asn, *org
	}
	if a, o := lookup("203.0.113.77"); a != 64500 || o != "EXAMPLE-NET with\ttab" {
		t.Errorf("203.0.113.77: %d %q", a, o)
	}
	if a, _ := lookup("2001:db8::5"); a != 64501 {
		t.Errorf("2001:db8::5: %d", a)
	}
	for _, ip := range []string{"1.0.2.1", "198.51.100.9", "9.9.9.9"} { // unrouted, replaced, outside
		if a, _ := lookup(ip); a != 0 {
			t.Errorf("%s: %d, want none", ip, a)
		}
	}
}

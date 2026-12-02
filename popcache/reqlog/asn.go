package reqlog

import (
	"bufio"
	"context"
	"io"
	"net/netip"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
)

// ASN ranges (iptoasn.com's ip2asn-combined.tsv: range start, range end, AS
// number, country, AS description; public domain) go into reqlog.asn_ranges, so
// every record — request, connection or packets — can be looked up by source
// address with reqlog.asn_of(src_ip), past records included.

type asnRange struct {
	start, end netip.Addr
	asn        int64
	country    string
	org        string
}

// parseASNRanges reads iptoasn TSV lines, skipping unrouted ranges (AS 0) and
// lines it cannot read.
func parseASNRanges(r io.Reader) ([]asnRange, error) {
	var out []asnRange
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		f := strings.SplitN(sc.Text(), "\t", 5)
		if len(f) < 4 {
			continue
		}
		start, err1 := netip.ParseAddr(f[0])
		end, err2 := netip.ParseAddr(f[1])
		asn, err3 := strconv.ParseInt(f[2], 10, 64)
		if err1 != nil || err2 != nil || err3 != nil || asn == 0 || start.Is4() != end.Is4() {
			continue
		}
		org := ""
		if len(f) == 5 {
			org = f[4]
		}
		out = append(out, asnRange{start: start, end: end, asn: asn, country: f[3], org: org})
	}
	return out, sc.Err()
}

// ReloadASN replaces reqlog.asn_ranges with the ranges read from r, in one
// transaction: readers see the old table until the new one is complete, and a
// failure leaves the old one. Returns how many ranges were loaded.
func (p *PgInserter) ReloadASN(ctx context.Context, r io.Reader) (int, error) {
	rows, err := parseASNRanges(r)
	if err != nil {
		return 0, err
	}
	err = pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `TRUNCATE reqlog.asn_ranges`); err != nil {
			return err
		}
		_, err := tx.CopyFrom(ctx, pgx.Identifier{"reqlog", "asn_ranges"},
			[]string{"start_ip", "end_ip", "asn", "country", "org"},
			pgx.CopyFromSlice(len(rows), func(i int) ([]any, error) {
				x := rows[i]
				fix := func(s string) string { return strings.ReplaceAll(s, "\x00", "") }
				return []any{x.start, x.end, x.asn, fix(x.country), fix(x.org)}, nil
			}))
		return err
	})
	if err != nil {
		return 0, err
	}
	return len(rows), nil
}

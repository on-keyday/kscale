package reqlog

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// A database without the quic_* columns (schema.sql not yet applied) still gets
// every connection row — TCP and QUIC — with the columns it has; one with them
// gets the QUIC facts too.
func TestConnRowsFollowTheDatabaseColumns(t *testing.T) {
	recs := []Record{
		{Kind: KindConn, ID: "c-tcp", TS: time.Now().UTC(), Node: "s1", SrcIP: "203.0.113.4",
			Conn: &ConnInfo{Transport: "tcp", TLS: true}},
		{Kind: KindConn, ID: "c-quic", TS: time.Now().UTC(), Node: "s1", SrcIP: "203.0.113.5",
			Conn: &ConnInfo{Transport: "quic", TLS: true, QUIC: &QUICInitial{Version: 1, DCID: make([]byte, 8), SCID: make([]byte, 4), TPFingerprint: "fp"}}},
	}
	for _, have := range []bool{false, true} {
		p := &PgInserter{}
		p.quic.probe = func(context.Context) (bool, error) { return have, nil }
		b, err := p.batch(context.Background(), recs)
		if err != nil {
			t.Fatal(err)
		}
		if len(b.QueuedQueries) != 2 {
			t.Fatalf("have=%v: %d statements, want 2", have, len(b.QueuedQueries))
		}
		for _, q := range b.QueuedQueries {
			names := strings.Contains(q.SQL, "quic")
			if names != have {
				t.Fatalf("have=%v: statement names the quic columns: %v\n%s", have, names, q.SQL)
			}
			want := 22
			if have {
				want = 27
			}
			if len(q.Arguments) != want || strings.Count(q.SQL, "$") != want {
				t.Fatalf("have=%v: %d arguments, %d placeholders, want %d", have, len(q.Arguments), strings.Count(q.SQL, "$"), want)
			}
		}
		if have && b.QueuedQueries[1].Arguments[22] != int64(1) {
			t.Fatalf("quic_version argument %v", b.QueuedQueries[1].Arguments[22])
		}
	}
}

// The columns are looked up once when present; while absent, again only after
// quicColumnsRecheck; a failed lookup is not kept.
func TestQUICColumnsProbe(t *testing.T) {
	now := time.Unix(1000, 0)
	answer, fail, calls := false, false, 0
	q := &quicColumns{
		now: func() time.Time { return now },
		probe: func(context.Context) (bool, error) {
			calls++
			if fail {
				return false, errors.New("database down")
			}
			return answer, nil
		},
	}
	ctx := context.Background()
	fail = true
	if q.has(ctx) || calls != 1 {
		t.Fatalf("failed probe: calls %d", calls)
	}
	fail = false
	if q.has(ctx) || calls != 2 {
		t.Fatalf("a failed probe was kept: calls %d", calls)
	}
	answer = true // the owner applies schema.sql
	now = now.Add(quicColumnsRecheck / 2)
	if q.has(ctx) || calls != 2 {
		t.Fatalf("asked again before the recheck: calls %d", calls)
	}
	now = now.Add(quicColumnsRecheck)
	if !q.has(ctx) || calls != 3 {
		t.Fatalf("not seen after the recheck: calls %d", calls)
	}
	if !q.has(ctx) || calls != 3 {
		t.Fatalf("present columns asked again: calls %d", calls)
	}
}

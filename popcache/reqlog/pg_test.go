package reqlog

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// TestPgInserter runs against a real Postgres initialised with db/init.sh. Set
// REQLOG_TEST_WRITER_DSN and REQLOG_TEST_READER_DSN to run it, e.g. with
//
//	podman run --rm -d --name reqlog-test -p 55432:5432 -e POSTGRES_PASSWORD=admin \
//	  -e REQLOG_WRITER_PASSWORD=w -e REQLOG_READER_PASSWORD=r \
//	  -v ./db/init.sh:/docker-entrypoint-initdb.d/init.sh:ro \
//	  -v ./db/schema.sql:/docker-entrypoint-initdb.d/reqlog-schema.psql:ro postgres:17.6
//	REQLOG_TEST_WRITER_DSN=postgres://reqlog_writer:w@127.0.0.1:55432/reqlog \
//	REQLOG_TEST_READER_DSN=postgres://reqlog_reader:r@127.0.0.1:55432/reqlog go test ./popcache/reqlog/
func TestPgInserter(t *testing.T) {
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
	if err := ins.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	id := "pgtest-" + time.Now().Format("150405.000000000")
	recs := []Record{
		Record{ID: id + "-a", TS: time.Now().UTC(), Node: "s1", SrcIP: "2001:db8::1", SrcPort: 443, Method: "POST",
			Host: "edge", Path: "/a\x00b", Headers: map[string][]string{"X\x00": {"v\x00"}}, Body: []byte("x\x00y"),
			Geo: &Geo{ASN: 64500, Country: "JP"}, TLS: &TLSInfo{SNI: "edge", Version: "TLS1.3"}, Status: 404, Handler: "origin"}.sanitized(),
		Record{ID: id + "-old", TS: time.Now().Add(-100 * 24 * time.Hour).UTC(), Node: "s2", SrcIP: "203.0.113.1", Method: "GET", Path: "/"},
	}
	if err := ins.Insert(ctx, recs); err != nil {
		t.Fatalf("insert: %v", err)
	}
	if err := ins.Insert(ctx, recs[:1]); err != nil {
		t.Fatalf("re-insert of the same id must be a no-op: %v", err)
	}

	rd, err := pgx.Connect(ctx, rdsn)
	if err != nil {
		t.Fatal(err)
	}
	defer rd.Close(ctx)
	var path, src, ua string
	var body []byte
	if err := rd.QueryRow(ctx, `SELECT path, host(src_ip), headers->'X␀'->>0, body FROM reqlog.requests WHERE id=$1`, id+"-a").
		Scan(&path, &src, &ua, &body); err != nil {
		t.Fatalf("reader select: %v", err)
	}
	if path != "/a␀b" || src != "2001:db8::1" || ua != "v␀" || string(body) != "x\x00y" {
		t.Fatalf("read back path=%q src=%q header=%q body=%q", path, src, ua, body)
	}
	if _, err := rd.Exec(ctx, `DELETE FROM reqlog.requests WHERE id=$1`, id+"-a"); err == nil {
		t.Error("the reader could delete")
	}
	// The writer sees ids (ON CONFLICT needs them), never what was recorded.
	if _, err := ins.pool.Exec(ctx, `SELECT path, headers, body FROM reqlog.requests`); err == nil {
		t.Error("the writer could read recorded content")
	}

	if err := ins.Prune(ctx, 90); err != nil {
		t.Fatalf("prune: %v", err)
	}
	var n int
	rd.QueryRow(ctx, `SELECT count(*) FROM reqlog.requests WHERE id=$1`, id+"-old").Scan(&n)
	if n != 0 {
		t.Error("prune kept a record older than 90 days")
	}
	rd.QueryRow(ctx, `SELECT count(*) FROM reqlog.requests WHERE id=$1`, id+"-a").Scan(&n)
	if n != 1 {
		t.Error("prune removed a recent record")
	}
}

// End to end: what the FileSink writes, the Shipper puts into Postgres.
func TestShipperIntoPostgres(t *testing.T) {
	wdsn, rdsn := os.Getenv("REQLOG_TEST_WRITER_DSN"), os.Getenv("REQLOG_TEST_READER_DSN")
	if wdsn == "" || rdsn == "" {
		t.Skip("REQLOG_TEST_WRITER_DSN / REQLOG_TEST_READER_DSN not set")
	}
	ctx := context.Background()
	dir := t.TempDir()
	sink, err := NewFileSink(dir, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	tag := "e2e-" + time.Now().Format("150405.000000000")
	for i := 0; i < 5; i++ {
		sink.Write(Record{ID: tag + "-" + string(rune('a'+i)), TS: time.Now().UTC(), Node: "s1", SrcIP: "198.51.100.2", Method: "GET", Path: "/" + tag})
	}
	ins, err := NewPgInserter(ctx, wdsn)
	if err != nil {
		t.Fatal(err)
	}
	defer ins.Close()
	n, err := (&Shipper{Dir: dir, Ins: ins, Batch: 2}).ShipOnce(ctx)
	if err != nil || n != 5 {
		t.Fatalf("shipped %d, %v", n, err)
	}
	rd, err := pgx.Connect(ctx, rdsn)
	if err != nil {
		t.Fatal(err)
	}
	defer rd.Close(ctx)
	var c int
	rd.QueryRow(ctx, `SELECT count(*) FROM reqlog.requests WHERE path=$1`, "/"+tag).Scan(&c)
	if c != 5 {
		t.Fatalf("%d rows in Postgres, want 5", c)
	}
}

// Connection records go to reqlog.connections; a request links to its connection.
func TestPgInserterConnections(t *testing.T) {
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
	// The catalog lookup, as the insert-only role: the connections table of a
	// database initialised with schema.sql has the quic_* columns; a table
	// without them, or no table, answers false.
	for table, want := range map[string]bool{"reqlog.connections": true, "reqlog.requests": false, "reqlog.no_such_table": false} {
		var ok bool
		if err := ins.pool.QueryRow(ctx, quicColumnsSQL, table).Scan(&ok); err != nil || ok != want {
			t.Fatalf("quic columns lookup on %s: %v (want %v), err %v", table, ok, want, err)
		}
	}
	id := "conntest-" + time.Now().Format("150405.000000000")
	recs := []Record{
		{Kind: KindConn, ID: id + "-c", TS: time.Now().UTC(), Node: "s1", SrcIP: "203.0.113.4", SrcPort: 5000,
			Conn: &ConnInfo{Transport: "tcp", TLS: true, HandshakeErr: "tls: client offered only unsupported versions: [301]",
				Hello:      &ClientHello{SNI: "probe", Versions: []string{"TLS1.0"}, Ciphers: []uint16{0x2f}, Fingerprint: "abc"},
				FirstBytes: []byte("\x16\x03\x01\x00"), FirstBytesTruncated: true,
				TLSFirstBytes: []byte("PROBE\x00"), TLSFirstBytesTruncated: true}},
		{Kind: KindConn, ID: id + "-q", TS: time.Now().UTC(), Node: "s1", SrcIP: "203.0.113.4", SrcPort: 5001,
			Conn: &ConnInfo{Transport: "quic", QUIC: &QUICInitial{Version: 0x1a2a3a4a, DCID: []byte{1, 2, 3, 4, 5, 6, 7, 8},
				SCID: []byte{9}, TransportParams: []TransportParam{{ID: 1, Value: "4064"}}, TPFingerprint: "tpfp"}}},
		{ID: id + "-r", TS: time.Now().UTC(), Node: "s1", SrcIP: "203.0.113.4", Method: "GET", Path: "/", ConnID: id + "-c"},
	}
	if err := ins.Insert(ctx, recs); err != nil {
		t.Fatalf("insert: %v", err)
	}
	rd, err := pgx.Connect(ctx, rdsn)
	if err != nil {
		t.Fatal(err)
	}
	defer rd.Close(ctx)
	var ok bool
	var herr, fp, sni string
	if err := rd.QueryRow(ctx, `SELECT c.handshake_ok, c.handshake_err, c.hello_fingerprint, c.hello->>'sni'
		FROM reqlog.requests r JOIN reqlog.connections c ON c.id = r.conn_id WHERE r.id=$1`, id+"-r").
		Scan(&ok, &herr, &fp, &sni); err != nil {
		t.Fatalf("join: %v", err)
	}
	if ok || herr == "" || fp != "abc" || sni != "probe" {
		t.Fatalf("connection row: ok=%v err=%q fp=%q sni=%q", ok, herr, fp, sni)
	}
	var first []byte
	var trunc bool
	if err := rd.QueryRow(ctx, `SELECT first_bytes, first_bytes_truncated FROM reqlog.connections WHERE id=$1`, id+"-c").
		Scan(&first, &trunc); err != nil {
		t.Fatalf("first bytes: %v", err)
	}
	if string(first) != "\x16\x03\x01\x00" || !trunc {
		t.Fatalf("first_bytes %q truncated=%v", first, trunc)
	}
	var inner []byte
	var innerTrunc bool
	if err := rd.QueryRow(ctx, `SELECT tls_first_bytes, tls_first_bytes_truncated FROM reqlog.connections WHERE id=$1`, id+"-c").
		Scan(&inner, &innerTrunc); err != nil {
		t.Fatalf("tls first bytes: %v", err)
	}
	if string(inner) != "PROBE\x00" || !innerTrunc {
		t.Fatalf("tls_first_bytes %q truncated=%v", inner, innerTrunc)
	}
	// Not captured (QUIC): NULL, not empty.
	var isNull bool
	if err := rd.QueryRow(ctx, `SELECT first_bytes IS NULL FROM reqlog.connections WHERE id=$1`, id+"-q").Scan(&isNull); err != nil || !isNull {
		t.Fatalf("quic first_bytes null=%v err=%v", isNull, err)
	}
	// The statement for a database without the quic_* columns, sent to a real
	// one: the row goes in, its QUIC facts left out.
	noQUIC := &PgInserter{pool: ins.pool}
	noQUIC.quic.probe = func(context.Context) (bool, error) { return false, nil }
	if err := noQUIC.Insert(ctx, []Record{{Kind: KindConn, ID: id + "-nq", TS: time.Now().UTC(), Node: "s1",
		SrcIP: "203.0.113.4", Conn: &ConnInfo{Transport: "quic", QUIC: &QUICInitial{Version: 1}}}}); err != nil {
		t.Fatalf("insert without quic columns: %v", err)
	}
	var nqNull bool
	if err := rd.QueryRow(ctx, `SELECT quic_version IS NULL FROM reqlog.connections WHERE id=$1`, id+"-nq").Scan(&nqNull); err != nil || !nqNull {
		t.Fatalf("row without quic columns: null=%v err=%v", nqNull, err)
	}
	var qver int64
	var dcil, scil int
	var tpfp, tp0 string
	if err := rd.QueryRow(ctx, `SELECT quic_version, quic_dcid_len, quic_scid_len, quic_tp_fingerprint,
		quic->'transport_params'->0->>'value' FROM reqlog.connections WHERE id=$1`, id+"-q").
		Scan(&qver, &dcil, &scil, &tpfp, &tp0); err != nil {
		t.Fatalf("quic columns: %v", err)
	}
	if qver != 0x1a2a3a4a || dcil != 8 || scil != 1 || tpfp != "tpfp" || tp0 != "4064" {
		t.Fatalf("quic columns: version=%x dcil=%d scil=%d fp=%q tp0=%q", qver, dcil, scil, tpfp, tp0)
	}
}

// Packets records go to reqlog.packet_counts.
func TestPgInserterPackets(t *testing.T) {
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
	id := "pkttest-" + time.Now().Format("150405.000000000")
	yes := true
	syn := uint64(40)
	if err := ins.Insert(ctx, []Record{{Kind: KindPackets, ID: id, TS: time.Now().UTC(), Node: "s3", SrcIP: "203.0.113.50",
		Packets: &PacketCount{Protocol: "Tcp", Port: 8890, Packets: 42, OpenPort: &yes, Syn: &syn}}}); err != nil {
		t.Fatal(err)
	}
	rd, err := pgx.Connect(ctx, rdsn)
	if err != nil {
		t.Fatal(err)
	}
	defer rd.Close(ctx)
	var n int64
	var proto string
	var open bool
	var gotSyn int64
	if err := rd.QueryRow(ctx, `SELECT packets, protocol, open_port, syn FROM reqlog.packet_counts WHERE id=$1`, id).Scan(&n, &proto, &open, &gotSyn); err != nil || n != 42 || proto != "Tcp" || !open || gotSyn != 40 {
		t.Fatalf("row: %d %q %v syn=%d %v", n, proto, open, gotSyn, err)
	}
}

// quic_long records go to reqlog.quic_long_counts; a missing SCID length is NULL.
func TestPgInserterQUICLong(t *testing.T) {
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
	id := "quiclongtest-" + time.Now().Format("150405.000000000")
	yes := true
	scid := 5
	if err := ins.Insert(ctx, []Record{
		{Kind: KindQUICLong, ID: id + "a", TS: time.Now().UTC(), Node: "s3", SrcIP: "203.0.113.50", Proto: "udp",
			QUICLong: &QUICLongCount{Port: 443, Version: 0xfaceb002, FixedBit: true, LongType: 2, DCIDLen: 255, SCIDLen: &scid, Packets: 42, OpenPort: &yes}},
		{Kind: KindQUICLong, ID: id + "b", TS: time.Now().UTC(), Node: "s3", SrcIP: "2001:db8:c1::", Proto: "udp",
			QUICLong: &QUICLongCount{Port: 8443, Version: 1, DCIDLen: 8, Packets: 1}},
	}); err != nil {
		t.Fatal(err)
	}
	rd, err := pgx.Connect(ctx, rdsn)
	if err != nil {
		t.Fatal(err)
	}
	defer rd.Close(ctx)
	var port, longType, dcid int
	var version, packets int64
	var gotSCID *int
	var fixed bool
	var open *bool
	var src string
	if err := rd.QueryRow(ctx, `SELECT host(src_ip), port, version, fixed_bit, long_type, dcid_len, scid_len, packets, open_port FROM reqlog.quic_long_counts WHERE id=$1`, id+"a").
		Scan(&src, &port, &version, &fixed, &longType, &dcid, &gotSCID, &packets, &open); err != nil ||
		src != "203.0.113.50" || port != 443 || version != 0xfaceb002 || !fixed || longType != 2 || dcid != 255 || gotSCID == nil || *gotSCID != 5 || packets != 42 || open == nil || !*open {
		t.Fatalf("row a: %s %d %#x %v %d %d %v %d %v: %v", src, port, version, fixed, longType, dcid, gotSCID, packets, open, err)
	}
	if err := rd.QueryRow(ctx, `SELECT host(src_ip), port, version, fixed_bit, long_type, dcid_len, scid_len, packets, open_port FROM reqlog.quic_long_counts WHERE id=$1`, id+"b").
		Scan(&src, &port, &version, &fixed, &longType, &dcid, &gotSCID, &packets, &open); err != nil ||
		src != "2001:db8:c1::" || port != 8443 || version != 1 || fixed || longType != 0 || dcid != 8 || gotSCID != nil || packets != 1 || open != nil {
		t.Fatalf("row b: %s %d %#x %v %d %d %v %d %v: %v", src, port, version, fixed, longType, dcid, gotSCID, packets, open, err)
	}
}

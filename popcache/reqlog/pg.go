package reqlog

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PgInserter stores records in reqlog.requests (db/schema.sql) as the insert-only
// role. Inserts are ON CONFLICT DO NOTHING on the record id, so a batch sent again
// after a lost acknowledgement is harmless.
type PgInserter struct {
	pool *pgxpool.Pool
	quic quicColumns
}

// quicColumns says whether reqlog.connections has the quic_* columns (added
// 2026-12-19 in db/schema.sql). schema.sql reaches a live database only when
// the owner applies it; until then a connection row naming those columns would
// be refused — every one, TCP included — so the writer leaves them out and
// drops the QUIC facts. It finds out from the catalog (pg_attribute, readable
// by the insert-only role): once present the answer is kept; while absent it
// asks again after quicColumnsRecheck, so applying the schema takes effect
// without a restart. A failed probe is not kept (asked again next insert); that
// batch goes without the QUIC facts. Each answer that changes, and each failed
// probe, is logged.
type quicColumns struct {
	mu      sync.Mutex
	present bool
	checked time.Time // last probe that answered "absent"
	probe   func(ctx context.Context) (bool, error)
	now     func() time.Time
	logger  *slog.Logger // nil: slog.Default()
}

const quicColumnsRecheck = 5 * time.Minute

// quicColumnsSQL: $1 is the table, 'reqlog.connections' (a parameter for the
// tests). A missing table answers false.
const quicColumnsSQL = `SELECT count(*) = 5 FROM pg_catalog.pg_attribute
 WHERE attrelid = to_regclass($1) AND attnum > 0 AND NOT attisdropped
 AND attname IN ('quic_version', 'quic_dcid_len', 'quic_scid_len', 'quic_tp_fingerprint', 'quic')`

func (q *quicColumns) has(ctx context.Context) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.present {
		return true
	}
	now := time.Now
	if q.now != nil {
		now = q.now
	}
	if !q.checked.IsZero() && now().Sub(q.checked) < quicColumnsRecheck {
		return false
	}
	if q.probe == nil {
		return false
	}
	log := q.logger
	if log == nil {
		log = slog.Default()
	}
	ok, err := q.probe(ctx)
	if err != nil {
		log.Warn("reqlog: could not look up the quic_* columns of reqlog.connections; this batch goes without QUIC facts", "error", err)
		return false
	}
	switch {
	case ok:
		q.present = true
		log.Info("reqlog: reqlog.connections has the quic_* columns; connection rows carry the QUIC facts")
	case q.checked.IsZero():
		log.Warn("reqlog: reqlog.connections lacks the quic_* columns (apply db/schema.sql); connection rows are written without the QUIC facts, checked again every few minutes")
	}
	if !ok {
		q.checked = now()
	}
	return ok
}

// NewPgInserter connects lazily to dsn (postgres://reqlog_writer:...@host:5432/reqlog).
func NewPgInserter(ctx context.Context, dsn string) (*PgInserter, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	cfg.MaxConns = 2
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	p := &PgInserter{pool: pool}
	p.quic.probe = func(ctx context.Context) (ok bool, err error) {
		err = pool.QueryRow(ctx, quicColumnsSQL, "reqlog.connections").Scan(&ok)
		return ok, err
	}
	return p, nil
}

// Close releases the connections.
func (p *PgInserter) Close() { p.pool.Close() }

const insertSQL = `INSERT INTO reqlog.requests (id, ts, node, src_ip, src_port, geo_asn, geo_org,
 geo_country, geo_city, proto, tls_sni, tls_alpn, tls_version, local_addr, method, host, path,
 query, headers, body, body_truncated, status, handler, resp_bytes, duration_ms, conn_id)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26)
 ON CONFLICT (id) DO NOTHING`

// insertConnSQL names the columns every reqlog database has; insertConnQUICSQL
// adds the quic_* ones (quicColumns).
const insertConnSQL = `INSERT INTO reqlog.connections (id, ts, node, src_ip, src_port, local_addr,
 transport, tls, handshake_ok, handshake_err, version, alpn, close_reason, requests, duration_ms,
 hello_sni, hello_fingerprint, hello, first_bytes, first_bytes_truncated, tls_first_bytes, tls_first_bytes_truncated)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22)
 ON CONFLICT (id) DO NOTHING`

const insertConnQUICSQL = `INSERT INTO reqlog.connections (id, ts, node, src_ip, src_port, local_addr,
 transport, tls, handshake_ok, handshake_err, version, alpn, close_reason, requests, duration_ms,
 hello_sni, hello_fingerprint, hello, first_bytes, first_bytes_truncated, tls_first_bytes, tls_first_bytes_truncated,
 quic_version, quic_dcid_len, quic_scid_len, quic_tp_fingerprint, quic)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27)
 ON CONFLICT (id) DO NOTHING`

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// Insert stores rs in one transaction.
func (p *PgInserter) Insert(ctx context.Context, rs []Record) error {
	b, err := p.batch(ctx, rs)
	if err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		return tx.SendBatch(ctx, b).Close()
	})
}

// batch builds the statements for rs. Connection rows name the quic_* columns
// only when the database has them.
func (p *PgInserter) batch(ctx context.Context, rs []Record) (*pgx.Batch, error) {
	b := &pgx.Batch{}
	withQUIC, asked := false, false
	for _, r := range rs {
		if r.Kind == KindConn {
			if !asked {
				withQUIC, asked = p.quic.has(ctx), true
			}
			if err := queueConn(b, r, withQUIC); err != nil {
				return nil, err
			}
			continue
		}
		if r.Kind == KindPackets {
			queuePackets(b, r)
			continue
		}
		if r.Kind == KindQUICLong {
			queueQUICLong(b, r)
			continue
		}
		var src any
		if a, err := netip.ParseAddr(r.SrcIP); err == nil {
			src = a
		}
		var asn, org, country, city any
		if r.Geo != nil {
			if r.Geo.ASN != 0 {
				asn = int64(r.Geo.ASN)
			}
			org, country, city = nullable(r.Geo.Org), nullable(r.Geo.Country), nullable(r.Geo.City)
		}
		var sni, alpn, ver any
		if r.TLS != nil {
			sni, alpn, ver = nullable(r.TLS.SNI), nullable(r.TLS.ALPN), nullable(r.TLS.Version)
		}
		headers, err := json.Marshal(r.Headers)
		if err != nil {
			return nil, err
		}
		b.Queue(insertSQL, r.ID, r.TS, r.Node, src, r.SrcPort, asn, org, country, city,
			r.Proto, sni, alpn, ver, nullable(r.LocalAddr), r.Method, r.Host, r.Path,
			nullable(r.Query), headers, r.Body, r.BodyTruncated, r.Status, nullable(r.Handler),
			r.RespBytes, r.DurationMs, nullable(r.ConnID))
	}
	return b, nil
}

// Ping checks the database answers.
func (p *PgInserter) Ping(ctx context.Context) error { return p.pool.Ping(ctx) }

// Prune drops records older than keepDays (reqlog.prune, the writer's only delete).
func (p *PgInserter) Prune(ctx context.Context, keepDays int) error {
	_, err := p.pool.Exec(ctx, `SELECT reqlog.prune($1)`, keepDays)
	return err
}

// queueConn queues one connection row; withQUIC: the database has the quic_*
// columns (otherwise the QUIC facts are left out).
func queueConn(b *pgx.Batch, r Record, withQUIC bool) error {
	c := r.Conn
	if c == nil {
		c = &ConnInfo{}
	}
	var src any
	if a, err := netip.ParseAddr(r.SrcIP); err == nil {
		src = a
	}
	var sni, fp, hello any
	if c.Hello != nil {
		raw, err := json.Marshal(c.Hello)
		if err != nil {
			return err
		}
		sni, fp, hello = nullable(c.Hello.SNI), nullable(c.Hello.Fingerprint), raw
	}
	args := []any{r.ID, r.TS, r.Node, src, r.SrcPort, nullable(r.LocalAddr),
		c.Transport, c.TLS, c.HandshakeOK, nullable(c.HandshakeErr), nullable(c.Version),
		nullable(c.ALPN), nullable(c.CloseReason), c.Requests, r.DurationMs, sni, fp, hello,
		c.FirstBytes, c.FirstBytesTruncated, c.TLSFirstBytes, c.TLSFirstBytesTruncated}
	if !withQUIC {
		b.Queue(insertConnSQL, args...)
		return nil
	}
	var qver, qdcid, qscid, qfp, quic any
	if q := c.QUIC; q != nil {
		raw, err := json.Marshal(q)
		if err != nil {
			return err
		}
		qver, qdcid, qscid, qfp, quic = int64(q.Version), len(q.DCID), len(q.SCID), nullable(q.TPFingerprint), raw
	}
	b.Queue(insertConnQUICSQL, append(args, qver, qdcid, qscid, qfp, quic)...)
	return nil
}

const insertPacketsSQL = `INSERT INTO reqlog.packet_counts (id, ts, node, src_ip, protocol, port, packets, open_port, syn)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT (id) DO NOTHING`

func queuePackets(b *pgx.Batch, r Record) {
	c := r.Packets
	if c == nil {
		c = &PacketCount{}
	}
	var src any
	if a, err := netip.ParseAddr(r.SrcIP); err == nil {
		src = a
	}
	var syn any
	if c.Syn != nil {
		syn = int64(*c.Syn)
	}
	b.Queue(insertPacketsSQL, r.ID, r.TS, r.Node, src, c.Protocol, c.Port, int64(c.Packets), c.OpenPort, syn)
}

const insertQUICLongSQL = `INSERT INTO reqlog.quic_long_counts (id, ts, node, src_ip, port, version, fixed_bit, long_type, dcid_len, scid_len, packets, open_port)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) ON CONFLICT (id) DO NOTHING`

func queueQUICLong(b *pgx.Batch, r Record) {
	c := r.QUICLong
	if c == nil {
		c = &QUICLongCount{}
	}
	var src any
	if a, err := netip.ParseAddr(r.SrcIP); err == nil {
		src = a
	}
	var scid any
	if c.SCIDLen != nil {
		scid = *c.SCIDLen
	}
	b.Queue(insertQUICLongSQL, r.ID, r.TS, r.Node, src, c.Port, int64(c.Version), c.FixedBit, c.LongType, c.DCIDLen, scid, int64(c.Packets), c.OpenPort)
}

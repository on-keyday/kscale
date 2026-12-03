package reqlog

import (
	"context"
	"encoding/json"
	"net/netip"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PgInserter stores records in reqlog.requests (db/schema.sql) as the insert-only
// role. Inserts are ON CONFLICT DO NOTHING on the record id, so a batch sent again
// after a lost acknowledgement is harmless.
type PgInserter struct {
	pool *pgxpool.Pool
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
	return &PgInserter{pool: pool}, nil
}

// Close releases the connections.
func (p *PgInserter) Close() { p.pool.Close() }

const insertSQL = `INSERT INTO reqlog.requests (id, ts, node, src_ip, src_port, geo_asn, geo_org,
 geo_country, geo_city, proto, tls_sni, tls_alpn, tls_version, local_addr, method, host, path,
 query, headers, body, body_truncated, status, handler, resp_bytes, duration_ms, conn_id)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26)
 ON CONFLICT (id) DO NOTHING`

const insertConnSQL = `INSERT INTO reqlog.connections (id, ts, node, src_ip, src_port, local_addr,
 transport, tls, handshake_ok, handshake_err, version, alpn, close_reason, requests, duration_ms,
 hello_sni, hello_fingerprint, hello, first_bytes, first_bytes_truncated, tls_first_bytes, tls_first_bytes_truncated)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22)
 ON CONFLICT (id) DO NOTHING`

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// Insert stores rs in one transaction.
func (p *PgInserter) Insert(ctx context.Context, rs []Record) error {
	b := &pgx.Batch{}
	for _, r := range rs {
		if r.Kind == KindConn {
			if err := queueConn(b, r); err != nil {
				return err
			}
			continue
		}
		if r.Kind == KindPackets {
			queuePackets(b, r)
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
			return err
		}
		b.Queue(insertSQL, r.ID, r.TS, r.Node, src, r.SrcPort, asn, org, country, city,
			r.Proto, sni, alpn, ver, nullable(r.LocalAddr), r.Method, r.Host, r.Path,
			nullable(r.Query), headers, r.Body, r.BodyTruncated, r.Status, nullable(r.Handler),
			r.RespBytes, r.DurationMs, nullable(r.ConnID))
	}
	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		return tx.SendBatch(ctx, b).Close()
	})
}

// Ping checks the database answers.
func (p *PgInserter) Ping(ctx context.Context) error { return p.pool.Ping(ctx) }

// Prune drops records older than keepDays (reqlog.prune, the writer's only delete).
func (p *PgInserter) Prune(ctx context.Context, keepDays int) error {
	_, err := p.pool.Exec(ctx, `SELECT reqlog.prune($1)`, keepDays)
	return err
}

func queueConn(b *pgx.Batch, r Record) error {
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
	b.Queue(insertConnSQL, r.ID, r.TS, r.Node, src, r.SrcPort, nullable(r.LocalAddr),
		c.Transport, c.TLS, c.HandshakeOK, nullable(c.HandshakeErr), nullable(c.Version),
		nullable(c.ALPN), nullable(c.CloseReason), c.Requests, r.DurationMs, sni, fp, hello,
		c.FirstBytes, c.FirstBytesTruncated, c.TLSFirstBytes, c.TLSFirstBytesTruncated)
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

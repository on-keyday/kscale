package edgecat

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/on-keyday/kscale/popcache/reqlog"
)

// Target is one row of reqlog.targets.
type Target struct {
	ID, Kind, Layer, Method, Path, Protocol, RefSource, Hypothesis, Status string
	Head                                                                   []byte
	Hits, Sources                                                          int64
	FirstSeen, LastSeen                                                    time.Time
	RefIDs, SampleIDs                                                      []string
	Expected                                                               json.RawMessage
}

// RefreshStats is what one Refresh saw.
type RefreshStats struct {
	HTTP, Raw, NewRows int
	// NucleiLoaded / RecogLoaded: that reference table holds data. Until it does,
	// the targets it covers (http / raw) all look unknown, so they are neither
	// re-matched nor reported as unknown.
	NucleiLoaded, RecogLoaded bool
}

// UnknownKinds is the target kinds whose references are loaded, so whose
// unmatched targets really are unknown.
func (st RefreshStats) UnknownKinds() []string {
	var k []string
	if st.NucleiLoaded {
		k = append(k, "http")
	}
	if st.RecogLoaded {
		k = append(k, "raw")
	}
	return k
}

// binarySignatures: known binary protocols are keyed by their fixed leading bytes,
// not by Head: their first line or 16 bytes carry per-connection values (a TLS
// ClientHello's random, length fields), which would make every connection its own
// target.
var binarySignatures = map[string]int{"tls": 3, "rdp": 2, "smb": 1}

const maxSamples = 5

func targetID(parts ...[]byte) string {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))[:32]
}

func httpTargetID(method, path string) string {
	return targetID([]byte("http"), []byte(method), []byte(path))
}

func rawTargetID(layer string, head []byte) string {
	return targetID([]byte("raw"), []byte(layer), head)
}

// The SQL side of Head (protocol.go): the first line through its newline, cut at
// 64 bytes; with no newline, the first 16 bytes. sentSQL is what a request-less
// connection sent (decrypted inside TLS, else the raw bytes unless they were a
// parsed ClientHello) — the same choice as nodewatch's sentBytes.
const (
	sentSQL  = `coalesce(tls_first_bytes, CASE WHEN hello_fingerprint IS NULL THEN first_bytes END)`
	layerSQL = `CASE WHEN tls_first_bytes IS NOT NULL THEN 'inside_tls' WHEN tls THEN 'tls_port_not_tls' ELSE 'plain' END`
	headSQL  = `CASE WHEN position('\x0a'::bytea IN s) > 0 THEN substr(s, 1, least(position('\x0a'::bytea IN s), 64))
		ELSE substr(s, 1, 16) END`
)

// Per (target, source): the source is checked in Go (reqlog.PublicAddr), the
// totals are folded there. Requests popcache's debug endpoints answered (handler
// "debug") are the operator's own probes and are left out.
const (
	httpGroupsSQL = `SELECT method, path, host(src_ip), count(*), min(ts), max(ts),
		(array_agg(id ORDER BY ts DESC))[1:2]
		FROM reqlog.requests WHERE src_ip IS NOT NULL AND method IS NOT NULL AND path IS NOT NULL
			AND handler IS DISTINCT FROM 'debug'
		GROUP BY 1, 2, 3`
	rawGroupsSQL = `SELECT layer, ` + headSQL + `, host(src_ip), count(*), min(ts), max(ts),
		(array_agg(id ORDER BY ts DESC))[1:2]
		FROM (SELECT ` + layerSQL + ` AS layer, ` + sentSQL + ` AS s, src_ip, ts, id
			FROM reqlog.connections WHERE requests = 0 AND src_ip IS NOT NULL) c
		WHERE length(s) > 0
		GROUP BY 1, 2, 3`
)

type fold struct {
	t       Target
	sources map[string]bool
}

func (f *fold) add(src string, n int64, first, last time.Time, ids []string) {
	f.t.Hits += n
	f.sources[src] = true
	if f.t.FirstSeen.IsZero() || first.Before(f.t.FirstSeen) {
		f.t.FirstSeen = first
	}
	if last.After(f.t.LastSeen) {
		f.t.LastSeen = last
	}
	f.t.SampleIDs = append(f.t.SampleIDs, ids...)
}

// Refresh recomputes the catalog from the records: one row per target (new ones
// inserted; counts, times and samples replaced, never added to), the protocol
// filled where the rules know it and it is still empty, then the references
// matched again. The matcher columns are only ever written here.
func (s *Store) Refresh(ctx context.Context) (RefreshStats, error) {
	var st RefreshStats
	folds := map[string]*fold{}
	get := func(t Target) *fold {
		f := folds[t.ID]
		if f == nil {
			f = &fold{t: t, sources: map[string]bool{}}
			folds[t.ID] = f
		}
		return f
	}
	public := func(src string) bool {
		a, err := netip.ParseAddr(src)
		return err == nil && reqlog.PublicAddr(a)
	}

	rows, err := s.pool.Query(ctx, httpGroupsSQL)
	if err != nil {
		return st, err
	}
	for rows.Next() {
		var method, path, src string
		var n int64
		var first, last time.Time
		var ids []string
		if err := rows.Scan(&method, &path, &src, &n, &first, &last, &ids); err != nil {
			rows.Close()
			return st, err
		}
		if !public(src) {
			continue
		}
		get(Target{ID: httpTargetID(method, path), Kind: "http", Method: method, Path: path, Protocol: "http"}).
			add(src, n, first, last, ids)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return st, err
	}

	rows, err = s.pool.Query(ctx, rawGroupsSQL)
	if err != nil {
		return st, err
	}
	for rows.Next() {
		var layer, src string
		var head []byte
		var n int64
		var first, last time.Time
		var ids []string
		if err := rows.Scan(&layer, &head, &src, &n, &first, &last, &ids); err != nil {
			rows.Close()
			return st, err
		}
		if !public(src) {
			continue
		}
		proto := ProtocolOf(head)
		if n := binarySignatures[proto]; n > 0 && len(head) > n {
			head = head[:n]
		}
		get(Target{ID: rawTargetID(layer, head), Kind: "raw", Layer: layer, Head: head, Protocol: proto}).
			add(src, n, first, last, ids)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return st, err
	}

	b := &pgx.Batch{}
	for _, f := range folds {
		t := f.t
		t.Sources = int64(len(f.sources))
		if len(t.SampleIDs) > maxSamples {
			t.SampleIDs = t.SampleIDs[:maxSamples]
		}
		if t.Kind == "http" {
			st.HTTP++
		} else {
			st.Raw++
		}
		b.Queue(`INSERT INTO reqlog.targets (id, kind, layer, method, path, head, protocol, protocol_by,
				first_seen, last_seen, hits, sources, sample_ids, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, CASE WHEN $7::text IS NOT NULL THEN 'rules' END, $8, $9, $10, $11, $12, now())
			ON CONFLICT (id) DO UPDATE SET first_seen = EXCLUDED.first_seen, last_seen = EXCLUDED.last_seen,
				hits = EXCLUDED.hits, sources = EXCLUDED.sources, sample_ids = EXCLUDED.sample_ids,
				protocol = coalesce(reqlog.targets.protocol, EXCLUDED.protocol),
				protocol_by = CASE WHEN reqlog.targets.protocol IS NULL AND EXCLUDED.protocol IS NOT NULL THEN 'rules'
					ELSE reqlog.targets.protocol_by END,
				updated_at = now()
			RETURNING (xmax = 0)`,
			t.ID, t.Kind, nullable(t.Layer), nullable(t.Method), nullable(t.Path), t.Head, nullable(t.Protocol),
			t.FirstSeen, t.LastSeen, t.Hits, t.Sources, t.SampleIDs).
			QueryRow(func(r pgx.Row) error {
				var inserted bool
				if err := r.Scan(&inserted); err != nil {
					return err
				}
				if inserted {
					st.NewRows++
				}
				return nil
			})
	}
	if err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// One refresh writes at a time: concurrent ones (another nodewatch, a test
		// beside a pass) would otherwise deadlock on each other's row locks.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('reqlog.targets refresh'))`); err != nil {
			return err
		}
		if err := tx.SendBatch(ctx, b).Close(); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM reqlog.ref_nuclei), EXISTS (SELECT 1 FROM reqlog.ref_recog)`).
			Scan(&st.NucleiLoaded, &st.RecogLoaded); err != nil {
			return err
		}
		// A table with nothing in it leaves its targets' references as they were.
		for _, m := range []struct {
			loaded bool
			sql    []string
		}{{st.NucleiLoaded, nucleiMatchSQL}, {st.RecogLoaded, recogMatchSQL}} {
			if !m.loaded {
				continue
			}
			for _, q := range m.sql {
				if _, err := tx.Exec(ctx, q); err != nil {
					return err
				}
			}
		}
		return nil
	}); err != nil {
		return st, err
	}
	return st, nil
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// nucleiMatchSQL re-derives the http targets' references: cleared, then the
// templates whose method is equal and whose pattern the path is LIKE, the most
// specific (longest literal part, then fewest wildcards) first, at most 10.
var nucleiMatchSQL = []string{
	`UPDATE reqlog.targets SET ref_source = NULL, ref_ids = NULL, expected = NULL WHERE kind = 'http' AND ref_source IS NOT NULL`,
	`UPDATE reqlog.targets t SET ref_source = 'nuclei', ref_ids = m.ids, expected = jsonb_build_object('nuclei', m.items)
	FROM (SELECT t2.id, array_agg(x.template_id ORDER BY x.lit DESC, x.wild, x.template_id) AS ids,
			jsonb_agg(jsonb_build_object('id', x.template_id, 'name', x.name, 'severity', x.severity, 'matchers', x.matchers)
				ORDER BY x.lit DESC, x.wild, x.template_id) AS items
		FROM reqlog.targets t2 CROSS JOIN LATERAL (
			SELECT * FROM (
				SELECT DISTINCT ON (n.template_id) n.template_id, n.name, n.severity, n.matchers,
					length(replace(n.path_like, '%', '')) AS lit,
					length(n.path_like) - length(replace(n.path_like, '%', '')) AS wild
				FROM reqlog.ref_nuclei n WHERE n.method = t2.method AND t2.path LIKE n.path_like
				ORDER BY n.template_id, length(replace(n.path_like, '%', '')) DESC,
					length(n.path_like) - length(replace(n.path_like, '%', ''))) y
			ORDER BY y.lit DESC, y.wild, y.template_id LIMIT 10) x
		WHERE t2.kind = 'http'
		GROUP BY t2.id) m
	WHERE t.id = m.id`,
}

// recogMatchSQL re-derives the raw targets' references: cleared, then Recog
// fingerprints of the target's protocol (at most 20) — only where the rules named
// the protocol; a model's guess never becomes a reference.
var recogMatchSQL = []string{
	`UPDATE reqlog.targets SET ref_source = NULL, ref_ids = NULL, expected = NULL WHERE kind = 'raw' AND ref_source IS NOT NULL`,
	`UPDATE reqlog.targets t SET ref_source = 'recog', ref_ids = m.ids, expected = jsonb_build_object('recog', m.items)
	FROM (SELECT t2.id, array_agg(x.file || '#' || left(md5(x.pattern), 12)) AS ids,
			jsonb_agg(jsonb_build_object('description', x.description, 'examples', x.examples[1:2], 'params', x.params)) AS items
		FROM reqlog.targets t2 CROSS JOIN LATERAL (
			SELECT r.file, r.pattern, r.description, r.examples, r.params
			FROM reqlog.ref_recog r WHERE r.protocol = t2.protocol
			ORDER BY r.file, r.description LIMIT 20) x
		WHERE t2.kind = 'raw' AND t2.protocol IS NOT NULL AND t2.protocol_by = 'rules'
		GROUP BY t2.id) m
	WHERE t.id = m.id`,
}

// List returns the catalog, most recently seen first.
func (s *Store) List(ctx context.Context, limit int) ([]Target, error) {
	return s.query(ctx, `ORDER BY last_seen DESC NULLS LAST LIMIT $1`, limit)
}

const targetCols = `id, kind, coalesce(layer, ''), coalesce(method, ''), coalesce(path, ''), coalesce(protocol, ''),
	coalesce(ref_source, ''), coalesce(hypothesis, ''), status, head, coalesce(hits, 0), coalesce(sources, 0),
	coalesce(first_seen, 'epoch'), coalesce(last_seen, 'epoch'), coalesce(ref_ids, '{}'), coalesce(sample_ids, '{}'), expected`

func (s *Store) query(ctx context.Context, where string, args ...any) ([]Target, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+targetCols+` FROM reqlog.targets `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Target
	for rows.Next() {
		var t Target
		if err := rows.Scan(&t.ID, &t.Kind, &t.Layer, &t.Method, &t.Path, &t.Protocol, &t.RefSource, &t.Hypothesis,
			&t.Status, &t.Head, &t.Hits, &t.Sources, &t.FirstSeen, &t.LastSeen, &t.RefIDs, &t.SampleIDs, &t.Expected); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

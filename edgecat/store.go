package edgecat

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Store is the catalog's database side (reqlog-db): metricsgw reloads the
// reference tables with the writer role, nodewatch's edge pass refreshes and
// annotates reqlog.targets with the reqlog_catalog role.
type Store struct{ pool *pgxpool.Pool }

// NewStore connects lazily to dsn.
func NewStore(ctx context.Context, dsn string) (*Store, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	cfg.MaxConns = 2
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return &Store{pool: pool}, nil
}

// Close releases the connections.
func (s *Store) Close() { s.pool.Close() }

// cleanText makes reference text storable in a text column: no NUL, valid UTF-8.
func cleanText(v string) string {
	return strings.ToValidUTF8(strings.ReplaceAll(v, "\x00", `\x00`), "�")
}

func cleanTexts(vs []string) []string {
	out := make([]string, len(vs))
	for i, v := range vs {
		out[i] = cleanText(v)
	}
	return out
}

// jsonOrNil passes raw JSON through (a NULL when empty), with its strings made
// storable (jsonb refuses \u0000). Invalid JSON is passed as it is, so the load
// fails and the previous table stays.
func jsonOrNil(raw json.RawMessage) any {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return raw
	}
	clean, err := json.Marshal(cleanJSON(v))
	if err != nil {
		return raw
	}
	return json.RawMessage(clean)
}

func cleanJSON(v any) any {
	switch t := v.(type) {
	case string:
		return cleanText(t)
	case []any:
		for i := range t {
			t[i] = cleanJSON(t[i])
		}
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, x := range t {
			out[cleanText(k)] = cleanJSON(x)
		}
		return out
	}
	return v
}

// reload replaces table with rows in one transaction.
func (s *Store) reload(ctx context.Context, table string, cols []string, n int, row func(i int) []any) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `TRUNCATE reqlog.`+table); err != nil {
			return err
		}
		_, err := tx.CopyFrom(ctx, pgx.Identifier{"reqlog", table}, cols,
			pgx.CopyFromSlice(n, func(i int) ([]any, error) { return row(i), nil }))
		return err
	})
}

// ReloadNuclei replaces reqlog.ref_nuclei.
func (s *Store) ReloadNuclei(ctx context.Context, refs []NucleiRef) error {
	return s.reload(ctx, "ref_nuclei", []string{"template_id", "name", "severity", "tags", "method", "path_like", "matchers"},
		len(refs), func(i int) []any {
			r := refs[i]
			return []any{cleanText(r.ID), cleanText(r.Name), cleanText(r.Severity), cleanTexts(r.Tags),
				cleanText(r.Method), cleanText(r.PathLike), jsonOrNil(r.Matchers)}
		})
}

// ReloadRecog replaces reqlog.ref_recog.
func (s *Store) ReloadRecog(ctx context.Context, refs []RecogRef) error {
	return s.reload(ctx, "ref_recog", []string{"file", "protocol", "description", "pattern", "params", "examples"},
		len(refs), func(i int) []any {
			r := refs[i]
			params := map[string]string{}
			for k, v := range r.Params {
				params[cleanText(k)] = cleanText(v)
			}
			raw, _ := json.Marshal(params)
			return []any{cleanText(r.File), cleanText(r.Protocol), cleanText(r.Description), cleanText(r.Pattern),
				json.RawMessage(raw), cleanTexts(r.Examples)}
		})
}

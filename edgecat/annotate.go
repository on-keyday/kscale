package edgecat

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// ErrNoTarget: the id names no row of reqlog.targets.
var ErrNoTarget = errors.New("no such target")

// Pending returns targets the model has not annotated yet (ignored ones left
// out), most recently seen first.
func (s *Store) Pending(ctx context.Context, limit int) ([]Target, error) {
	return s.query(ctx, `WHERE hypothesis IS NULL AND status <> 'ignored' ORDER BY last_seen DESC NULLS LAST LIMIT $1`, limit)
}

// Annotate stores the model's hypothesis on an existing target. protocol is
// written only where the rules left it empty; the matcher is never touched.
func (s *Store) Annotate(ctx context.Context, id, protocol, hypothesis, model string) error {
	tag, err := s.pool.Exec(ctx, `UPDATE reqlog.targets SET hypothesis = $2, hypothesis_by = $3, annotated_at = now(),
			protocol = coalesce(protocol, nullif($4, '')),
			status = CASE WHEN status = 'ignored' THEN status ELSE 'annotated' END
		WHERE id = $1`, id, cleanText(hypothesis), cleanText(model), cleanText(protocol))
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNoTarget
	}
	return nil
}

// TakeUnknown returns the targets no reference matched that the operator has not
// been told about, and a commit that marks exactly those as told. Call commit
// only once the notice went out.
func (s *Store) TakeUnknown(ctx context.Context) ([]Target, func(context.Context) error, error) {
	ts, err := s.query(ctx, `WHERE ref_source IS NULL AND notified_at IS NULL AND status <> 'ignored'
		ORDER BY first_seen NULLS LAST LIMIT 1000`)
	if err != nil {
		return nil, nil, err
	}
	ids := make([]string, len(ts))
	for i, t := range ts {
		ids[i] = t.ID
	}
	commit := func(ctx context.Context) error {
		if len(ids) == 0 {
			return nil
		}
		_, err := s.pool.Exec(ctx, `UPDATE reqlog.targets SET notified_at = now() WHERE id = ANY($1)`, ids)
		return err
	}
	return ts, commit, nil
}

// SampleOrgs returns the ASN organisations of the sources behind sample ids.
func (s *Store) SampleOrgs(ctx context.Context, ids []string) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT a.org FROM (
			SELECT src_ip FROM reqlog.requests WHERE id = ANY($1)
			UNION SELECT src_ip FROM reqlog.connections WHERE id = ANY($1)) x
		CROSS JOIN LATERAL reqlog.asn_of(x.src_ip) a WHERE a.org IS NOT NULL`, ids)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

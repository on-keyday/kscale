package edgecat

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// The Postgres tests run against a database initialised with
// popcache/reqlog/db/init.sh (see popcache/reqlog/pg_test.go), with the catalog
// role too:
//
//	podman run --rm -d --name reqlog-test -p 55432:5432 -e POSTGRES_PASSWORD=admin \
//	  -e REQLOG_WRITER_PASSWORD=w -e REQLOG_READER_PASSWORD=r -e REQLOG_CATALOG_PASSWORD=c \
//	  -v ./popcache/reqlog/db/init.sh:/docker-entrypoint-initdb.d/init.sh:ro \
//	  -v ./popcache/reqlog/db/schema.sql:/docker-entrypoint-initdb.d/reqlog-schema.psql:ro postgres:17.6
//	REQLOG_TEST_WRITER_DSN=postgres://reqlog_writer:w@127.0.0.1:55432/reqlog \
//	REQLOG_TEST_READER_DSN=postgres://reqlog_reader:r@127.0.0.1:55432/reqlog \
//	REQLOG_TEST_CATALOG_DSN=postgres://reqlog_catalog:c@127.0.0.1:55432/reqlog go test ./edgecat/
type testDSNs struct{ writer, reader, catalog string }

func dsns(t *testing.T) testDSNs {
	t.Helper()
	d := testDSNs{os.Getenv("REQLOG_TEST_WRITER_DSN"), os.Getenv("REQLOG_TEST_READER_DSN"), os.Getenv("REQLOG_TEST_CATALOG_DSN")}
	if d.writer == "" || d.reader == "" || d.catalog == "" {
		t.Skip("REQLOG_TEST_WRITER_DSN / _READER_DSN / _CATALOG_DSN not set")
	}
	return d
}

func connect(t *testing.T, dsn string) *pgx.Conn {
	t.Helper()
	c, err := pgx.Connect(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close(context.Background()) })
	return c
}

func uniq(prefix string) string { return prefix + "-" + time.Now().Format("150405.000000000") }

// The catalog role writes the catalog and nothing else.
func TestCatalogRoleBounds(t *testing.T) {
	d := dsns(t)
	ctx := context.Background()
	c := connect(t, d.catalog)
	id := uniq("roletest")
	if _, err := c.Exec(ctx, `INSERT INTO reqlog.targets (id, kind) VALUES ($1, 'http')`, id); err != nil {
		t.Fatalf("insert target: %v", err)
	}
	if _, err := c.Exec(ctx, `UPDATE reqlog.targets SET hypothesis = 'x' WHERE id = $1`, id); err != nil {
		t.Fatalf("update target: %v", err)
	}
	if _, err := c.Exec(ctx, `SELECT count(*) FROM reqlog.requests`); err != nil {
		t.Fatalf("read requests: %v", err)
	}
	_, err := c.Exec(ctx, `INSERT INTO reqlog.requests (id, ts, node) VALUES ($1, now(), 's1')`, id)
	if err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("catalog role wrote reqlog.requests: %v", err)
	}
	// The reader (Grafana, chat) reads the catalog.
	r := connect(t, d.reader)
	if _, err := r.Exec(ctx, `SELECT count(*) FROM reqlog.targets`); err != nil {
		t.Fatalf("reader on targets: %v", err)
	}
}

// metricsgw (the writer role) replaces the reference tables.
func TestWriterLoadsRefs(t *testing.T) {
	d := dsns(t)
	ctx := context.Background()
	w := connect(t, d.writer)
	tx, err := w.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	for _, q := range []string{
		`TRUNCATE reqlog.ref_nuclei`,
		`INSERT INTO reqlog.ref_nuclei (template_id, method, path_like) VALUES ('t', 'GET', '/x')`,
		`TRUNCATE reqlog.ref_recog`,
		`INSERT INTO reqlog.ref_recog (file, protocol, pattern) VALUES ('ssh_banners.xml', 'ssh', '^SSH-')`,
	} {
		if _, err := tx.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
}

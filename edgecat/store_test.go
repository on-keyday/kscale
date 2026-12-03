package edgecat

import (
	"context"
	"encoding/json"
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

func storeFor(t *testing.T, dsn string) *Store {
	t.Helper()
	s, err := NewStore(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

func count(t *testing.T, c *pgx.Conn, table string) int {
	t.Helper()
	var n int
	if err := c.QueryRow(context.Background(), `SELECT count(*) FROM `+table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// A failed reload (here: matchers that are not JSON) leaves the previous table.
func TestReloadKeepsOldOnFailure(t *testing.T) {
	d := dsns(t)
	ctx := context.Background()
	s := storeFor(t, d.writer)
	ok := []NucleiRef{
		{ID: "a", Method: "GET", PathLike: "/.env", Matchers: json.RawMessage(`[{"type":"word"}]`)},
		{ID: "b", Method: "POST", PathLike: "/x", Tags: []string{"t"}},
	}
	if err := s.ReloadNuclei(ctx, ok); err != nil {
		t.Fatal(err)
	}
	if err := s.ReloadNuclei(ctx, []NucleiRef{{ID: "c", Method: "GET", PathLike: "/y", Matchers: json.RawMessage(`{not json`)}}); err == nil {
		t.Fatal("bad matchers loaded")
	}
	r := connect(t, d.reader)
	if n := count(t, r, "reqlog.ref_nuclei"); n != 2 {
		t.Fatalf("ref_nuclei has %d rows after a failed reload, want 2", n)
	}
	// Decoded examples can hold NUL and bytes that are not UTF-8, which a text
	// column refuses: they must not fail the whole reload.
	if err := s.ReloadRecog(ctx, []RecogRef{{File: "ssh_banners.xml", Protocol: "ssh", Pattern: "^SSH-",
		Params: map[string]string{"service.vendor": "X"}, Examples: []string{"SSH-2.0-X", "bin\x00ary\xff"}}}); err != nil {
		t.Fatal(err)
	}
	if n := count(t, r, "reqlog.ref_recog"); n != 1 {
		t.Fatalf("ref_recog has %d rows", n)
	}
}

// Some real nuclei matchers carry the JSON escape \u0000, which jsonb refuses:
// one such template must not fail the whole reload.
func TestReloadNucleiNULInMatchers(t *testing.T) {
	d := dsns(t)
	s := storeFor(t, d.writer)
	refs := []NucleiRef{{ID: "nul", Method: "GET", PathLike: "/n", Matchers: json.RawMessage(`[{"type":"binary","words":["a\u0000b"]}]`)}}
	if err := s.ReloadNuclei(context.Background(), refs); err != nil {
		t.Fatalf("reload with \\u0000 in matchers: %v", err)
	}
	var words string
	if err := connect(t, d.reader).QueryRow(context.Background(), `SELECT matchers->0->'words'->>0 FROM reqlog.ref_nuclei WHERE template_id='nul'`).Scan(&words); err != nil {
		t.Fatal(err)
	}
	if words != `a\x00b` {
		t.Fatalf("words %q", words)
	}
}

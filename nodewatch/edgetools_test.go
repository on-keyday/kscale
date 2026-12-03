package nodewatch

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/edgecat"
	"github.com/on-keyday/kscale/popcache/reqlog"
)

func TestEscapeBytes(t *testing.T) {
	if got := escapeBytes([]byte("a\\b\x00\xff\r\n")); got != "a\\\\b\\000\\377\r\n" {
		t.Fatalf("escapeBytes = %q", got)
	}
}

func TestEdgeToolsEscapeAndNote(t *testing.T) {
	wdsn, cdsn := os.Getenv("REQLOG_TEST_WRITER_DSN"), os.Getenv("REQLOG_TEST_CATALOG_DSN")
	if wdsn == "" || cdsn == "" {
		t.Skip("REQLOG_TEST_WRITER_DSN / REQLOG_TEST_CATALOG_DSN not set")
	}
	ctx := context.Background()
	tag := "edgetool-" + time.Now().Format("150405.000000000")
	ins, err := reqlog.NewPgInserter(ctx, wdsn)
	if err != nil {
		t.Fatal(err)
	}
	defer ins.Close()
	if err := ins.Insert(ctx, []reqlog.Record{{Kind: reqlog.KindConn, ID: tag, TS: time.Now().UTC(), Node: "s1", SrcIP: "198.51.100.15",
		Conn: &reqlog.ConnInfo{Transport: "tcp", FirstBytes: []byte("\x00\xff" + tag + "\n")}}}); err != nil {
		t.Fatal(err)
	}
	s, err := edgecat.NewStore(ctx, cdsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	tools := map[string]Tool{}
	for _, tl := range EdgeCatalogTools(s, "test-model") {
		tools[tl.Name()] = tl
	}
	out, err := tools["edge_targets_pending"].Exec(ctx, json.RawMessage(`{"limit":500}`))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(out), &m); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	if !strings.Contains(out, `\\000\\377`+tag) || !strings.Contains(m["note"].(string), "attacker") {
		t.Fatalf("pending output lacks the escaped head or the note: %.600s", out)
	}
	_, err = tools["annotate_target"].Exec(ctx, json.RawMessage(`{"id":"no-such-`+tag+`","hypothesis":"x"}`))
	var re *RetryableError
	if !errors.As(err, &re) {
		t.Fatalf("annotate unknown id: %v", err)
	}
}

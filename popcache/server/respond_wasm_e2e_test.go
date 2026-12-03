package server

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/tetratelabs/wazero"

	"github.com/on-keyday/kscale/popcache/edge"
)

// forbiddenInAnswers are words an edge answer must never carry: they name the
// machinery behind the edge.
var forbiddenInAnswers = []string{"kscale", "wasm", "popcache", "hello from"}

// TestRespondWithRealWasm runs a real module (EDGE_TEST_WASM) through the real
// runtime and mainHandler, registered for every method under "/" like a module
// that answers by itself. EDGE_TEST_EXPECT, if set, must appear in GET /'s body.
// The module's content is not in this test: it only checks the shape of answers.
func TestRespondWithRealWasm(t *testing.T) {
	path := os.Getenv("EDGE_TEST_WASM")
	if path == "" {
		t.Skip("EDGE_TEST_WASM not set")
	}
	binary, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	rt := wazero.NewRuntime(ctx)
	defer rt.Close(ctx)
	// The production per-hook budget (server.go's default), not a generous one.
	ec, err := edge.NewEdgeComputing(rt, 100*time.Millisecond, slog.New(slog.DiscardHandler), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ec.Close()
	if err := ec.Register(ctx, edge.ModuleSpec{ID: 1, Method: "*", Path: "/", MatchType: edge.MatchTypePrefix, FilePath: "m.wasm", Answers: true}, binary); err != nil {
		t.Fatal(err)
	}
	s, hits := serverWithEdge(t, ec)

	do := func(method, target, body string, hdr ...string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "http://edge.test"+target, strings.NewReader(body))
		for i := 0; i+1 < len(hdr); i += 2 {
			req.Header.Set(hdr[i], hdr[i+1])
		}
		rec := httptest.NewRecorder()
		s.mainHandler(rec, req)
		for k, vs := range rec.Header() {
			for _, v := range append(vs, k) {
				for _, w := range forbiddenInAnswers {
					if strings.Contains(strings.ToLower(v), w) {
						t.Errorf("%s %s: header %s: %q names %q", method, target, k, v, w)
					}
				}
			}
		}
		for _, w := range forbiddenInAnswers {
			if strings.Contains(strings.ToLower(rec.Body.String()), w) {
				t.Errorf("%s %s: body names %q", method, target, w)
			}
		}
		return rec
	}

	root := do(http.MethodGet, "/", "")
	if root.Code != http.StatusOK {
		t.Errorf("GET / = %d", root.Code)
	}
	if want := os.Getenv("EDGE_TEST_EXPECT"); want != "" && !strings.Contains(root.Body.String(), want) {
		t.Errorf("GET / lacks %q", want)
	}
	if rec := do(http.MethodGet, fmt.Sprintf("/no-such-%d", time.Now().UnixNano()), ""); rec.Code != http.StatusNotFound {
		t.Errorf("unknown path = %d, want 404", rec.Code)
	}
	if rec := do(http.MethodHead, "/", ""); rec.Body.Len() != 0 {
		t.Errorf("HEAD / has a %d-byte body", rec.Body.Len())
	}
	do(http.MethodPost, "/xmlrpc.php", "<?xml version=\"1.0\"?><methodCall><methodName>system.listMethods</methodName></methodCall>")
	// Requests beyond the ABI's widths or the module's first buffer (fuzzers and
	// scanners send these): still answered, never the origin.
	var many []string
	for i := 0; i < 300; i++ {
		many = append(many, fmt.Sprintf("k%d=v", i))
	}
	if rec := do(http.MethodGet, "/?"+strings.Join(many, "&"), ""); rec.Code != http.StatusOK {
		t.Errorf("300 query pairs = %d", rec.Code)
	}
	big := strings.Repeat("c", 40000)
	if rec := do(http.MethodGet, "/", "", "Cookie", big+big, "X-Pad", big); rec.Code != http.StatusOK {
		t.Errorf("120KB of headers = %d", rec.Code)
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("origin called %d times", n)
	}
}

package server

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/on-keyday/kscale/popcache/reqlog"
)

type recSink struct {
	mu   sync.Mutex
	recs []reqlog.Record
}

func (s *recSink) Write(r reqlog.Record) {
	s.mu.Lock()
	s.recs = append(s.recs, r)
	s.mu.Unlock()
}

// The server's handler chain records a request it proxies to the origin, under
// the agent's node name and with who answered it; without a request log nothing
// is wrapped.
func TestServerRecordsProxiedRequest(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "from origin")
	}))
	defer origin.Close()
	s, err := NewServer(Config{NodeID: "popcache", OriginURL: origin.URL}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	sink := &recSink{}
	s.SetRequestLog(sink, "s1")
	h := s.setHandlers()

	req := httptest.NewRequest("POST", "http://edge.example/cgi-bin/x?a=1", strings.NewReader("payload"))
	req.RemoteAddr = "203.0.113.5:4444"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if len(sink.recs) != 1 {
		t.Fatalf("want 1 record, got %d", len(sink.recs))
	}
	r := sink.recs[0]
	if r.Node != "s1" || r.Handler != "origin" || r.Method != "POST" || r.Path != "/cgi-bin/x" || string(r.Body) != "payload" || r.Status != http.StatusOK {
		t.Fatalf("record %+v", r)
	}
	if !strings.Contains(rec.Body.String(), "from origin") {
		t.Fatalf("response %q", rec.Body.String())
	}
}

package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/on-keyday/kscale/popcache/edge"
	"github.com/on-keyday/kscale/popcache/reqlog"
)

// The debug endpoints (/statusz, /latencyz, /streamz, /ipz) answer only under
// the secret prefix; without it — and with no prefix configured — the path is
// an ordinary request for the edge module.
func TestDebugEndpointsBehindPrefix(t *testing.T) {
	fe := &fakeEdge{
		reqDiffs:  []edge.DiffData{routingDiff(edge.Routing_Respond)},
		respDiffs: []edge.DiffData{statusDiff(404), bodyDiff("module-answer")},
	}
	get := func(h http.Handler, path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		return rec
	}

	s, _ := serverWithEdge(t, fe)
	h := s.setHandlers()
	for _, p := range []string{"/statusz", "/ipz", "/latencyz"} {
		if rec := get(h, p); rec.Body.String() != "module-answer" {
			t.Errorf("no prefix: %s answered %d %q", p, rec.Code, rec.Body.String())
		}
	}

	s, _ = serverWithEdge(t, fe)
	s.SetDebugPrefix("/k3y")
	h = s.setHandlers()
	if rec := get(h, "/k3y/statusz"); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "uptime") {
		t.Errorf("/k3y/statusz = %d %q", rec.Code, rec.Body.String())
	}
	if rec := get(h, "/k3y/latencyz"); rec.Code != http.StatusNoContent {
		t.Errorf("/k3y/latencyz = %d", rec.Code)
	}
	if rec := get(h, "/statusz"); rec.Body.String() != "module-answer" {
		t.Errorf("/statusz without the prefix answered %d %q", rec.Code, rec.Body.String())
	}
}

// The debug endpoints are the operator's own probes: their requests are recorded
// with handler "debug" so the attack catalog can leave them out.
func TestDebugEndpointsRecordedAsDebug(t *testing.T) {
	fe := &fakeEdge{
		reqDiffs:  []edge.DiffData{routingDiff(edge.Routing_Respond)},
		respDiffs: []edge.DiffData{statusDiff(404), bodyDiff("module-answer")},
	}
	s, _ := serverWithEdge(t, fe)
	s.SetDebugPrefix("/k3y")
	sink := &recSink{}
	h := reqlog.Middleware(s.setHandlers(), reqlog.Options{Node: "t", Sink: sink})
	for _, p := range []string{"/k3y/statusz", "/k3y/ipz", "/k3y/latencyz", "/statusz"} {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, p, nil))
	}
	want := map[string]string{"/k3y/statusz": "debug", "/k3y/ipz": "debug", "/k3y/latencyz": "debug", "/statusz": "wasm"}
	if len(sink.recs) != len(want) {
		t.Fatalf("%d records", len(sink.recs))
	}
	for _, r := range sink.recs {
		if r.Handler != want[r.Path] {
			t.Errorf("%s recorded handler %q, want %q", r.Path, r.Handler, want[r.Path])
		}
	}
}

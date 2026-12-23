package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/on-keyday/kscale/popcache/cache"
	"github.com/on-keyday/kscale/popcache/edge"
	"github.com/on-keyday/kscale/popcache/reqlog"
)

// fakeEdge stands in for the wasm runtime: the request phase hands back reqDiffs,
// the response phase respDiffs.
type fakeEdge struct {
	reqDiffs, respDiffs []edge.DiffData
}

func (f *fakeEdge) Close() error                                            { return nil }
func (f *fakeEdge) Register(context.Context, edge.ModuleSpec, []byte) error { return nil }
func (f *fakeEdge) Unregister(uint32) error                                 { return nil }
func (f *fakeEdge) ListRegistered() []*edge.ModuleInfo                      { return nil }
func (f *fakeEdge) SetPopcacheConfigProvider(edge.PopcacheConfigProvider)   {}
func (f *fakeEdge) StartRequest(context.Context, *http.Request) (uint64, error) {
	return 1, nil
}
func (f *fakeEdge) ProcessRequest(context.Context, uint64, uint32, *http.Request) error { return nil }
func (f *fakeEdge) ProcessResponse(context.Context, uint64, *http.Response) error       { return nil }
func (f *fakeEdge) ProcessStream(context.Context, uint64) (edge.StreamStep, error) {
	return edge.StreamStep{}, errors.New("not a stream")
}
func (f *fakeEdge) FinishRequest(context.Context, uint64) error { return nil }
func (f *fakeEdge) Answers(uint64) bool                         { return false }
func (f *fakeEdge) SweepState() edge.StateStats                 { return edge.StateStats{} }
func (f *fakeEdge) SourceVerdicts() []edge.SourceVerdict        { return nil }
func (f *fakeEdge) ModifyRequest(_ context.Context, _ uint64, modify func([]edge.DiffData) error, _ bool) error {
	return modify(f.reqDiffs)
}
func (f *fakeEdge) ModifyResponse(_ context.Context, _ uint64, modify func([]edge.DiffData) error, _ bool) error {
	return modify(f.respDiffs)
}

func routingDiff(r edge.Routing) edge.DiffData {
	var d edge.DiffData
	d.DiffType = edge.DiffDataType_Routing
	d.SetRouting(r)
	return d
}

func statusDiff(code uint16) edge.DiffData {
	var d edge.DiffData
	d.DiffType = edge.DiffDataType_Status
	d.Kind = edge.DiffKind_Replace
	d.SetStatus(code)
	return d
}

func fieldDiff(k, v string) edge.DiffData {
	var f edge.Field
	f.Key.SetData([]byte(k))
	f.Value.SetData([]byte(v))
	var d edge.DiffData
	d.DiffType = edge.DiffDataType_Field
	d.Kind = edge.DiffKind_Replace
	d.SetField(f)
	return d
}

func bodyDiff(s string) edge.DiffData {
	var b edge.Body
	b.SetBody([]byte(s))
	var d edge.DiffData
	d.DiffType = edge.DiffDataType_Body
	d.Kind = edge.DiffKind_Replace
	d.SetBody(b)
	return d
}

type handlerSink struct {
	mu   sync.Mutex
	recs []reqlog.Record
}

func (s *handlerSink) Write(r reqlog.Record) { s.mu.Lock(); s.recs = append(s.recs, r); s.mu.Unlock() }

// serverWithEdge builds a Server around fe whose origin counts its hits.
func serverWithEdge(t *testing.T, fe edge.EdgeComputer) (*Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		io.WriteString(w, "from origin")
	}))
	t.Cleanup(origin.Close)
	u, _ := url.Parse(origin.URL)
	s := &Server{ec: fe, logger: slog.New(slog.DiscardHandler), cache: cache.NewCache()}
	s.originURL.Store(u)
	return s, &hits
}

// respond: the wasm answers; neither origin nor cache is used, the host adds no
// header of its own, and the request log says the wasm answered.
func TestMainHandlerRespond(t *testing.T) {
	fe := &fakeEdge{
		reqDiffs:  []edge.DiffData{routingDiff(edge.Routing_Respond)},
		respDiffs: []edge.DiffData{statusDiff(404), fieldDiff("Server", "ExampleServer"), fieldDiff("X-MixedCase-Tag", "a1"), bodyDiff("module-body")},
	}
	s, hits := serverWithEdge(t, fe)
	sink := &handlerSink{}
	h := reqlog.Middleware(http.HandlerFunc(s.mainHandler), reqlog.Options{Node: "t", Sink: sink})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/x", nil))
	if rec.Code != 404 || rec.Body.String() != "module-body" || rec.Header().Get("Server") != "ExampleServer" {
		t.Fatalf("got %d %q %v", rec.Code, rec.Body.String(), rec.Header())
	}
	// The module's header names go out as it wrote them (a real server's
	// "X-MixedCase-Tag", not Go's canonical "X-Mixedcase-Tag").
	if _, ok := rec.Header()["X-MixedCase-Tag"]; !ok {
		t.Fatalf("header case not kept: %v", rec.Header())
	}
	if v := rec.Header().Get("X-KScale-PoPCache-Hit"); v != "" {
		t.Fatalf("host header leaked: %q", v)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("origin called %d times", n)
	}
	if len(sink.recs) != 1 || sink.recs[0].Handler != "wasm" {
		t.Fatalf("request log: %+v", sink.recs)
	}
}

// deny keeps its behaviour: 403 from the host, marked as not a cache hit.
func TestMainHandlerDenyUnchanged(t *testing.T) {
	s, hits := serverWithEdge(t, &fakeEdge{reqDiffs: []edge.DiffData{routingDiff(edge.Routing_Deny)}})
	rec := httptest.NewRecorder()
	s.mainHandler(rec, httptest.NewRequest(http.MethodGet, "/x", nil))
	if rec.Code != http.StatusForbidden || rec.Header().Get("X-KScale-PoPCache-Hit") != "false" || hits.Load() != 0 {
		t.Fatalf("deny: %d %v hits=%d", rec.Code, rec.Header(), hits.Load())
	}
}

// answersEdge is a fakeEdge whose module answers every request itself.
type answersEdge struct {
	fakeEdge
	reqErr   error
	startErr error
}

func (a *answersEdge) Answers(uint64) bool { return true }
func (a *answersEdge) StartRequest(context.Context, *http.Request) (uint64, error) {
	if a.startErr != nil {
		return 0, a.startErr
	}
	return 1, nil
}
func (a *answersEdge) ModifyRequest(ctx context.Context, id uint64, modify func([]edge.DiffData) error, c bool) error {
	if a.reqErr != nil {
		return a.reqErr
	}
	return a.fakeEdge.ModifyRequest(ctx, id, modify, c)
}

// A module that answers every request never lets one reach the origin: when it
// gives no answer, fails, or cannot start, the connection is dropped.
func TestAnswersModuleNeverFallsThrough(t *testing.T) {
	for name, fe := range map[string]*answersEdge{
		"no decision":   {},
		"request error": {reqErr: errors.New("wasm trapped")},
		"start error":   {startErr: fmt.Errorf("%w: instantiate", edge.ErrAnswersModuleFailed)},
	} {
		t.Run(name, func(t *testing.T) {
			s, hits := serverWithEdge(t, fe)
			srv := httptest.NewServer(http.HandlerFunc(s.mainHandler))
			defer srv.Close()
			resp, err := http.Get(srv.URL + "/x")
			if err == nil {
				body, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				t.Fatalf("got an answer %d %q, want the connection dropped", resp.StatusCode, body)
			}
			if n := hits.Load(); n != 0 {
				t.Fatalf("origin called %d times", n)
			}
		})
	}
}

// A module that does not answer everything keeps the old fallthrough on cont.
func TestMainHandlerContUnchanged(t *testing.T) {
	s, hits := serverWithEdge(t, &fakeEdge{})
	rec := httptest.NewRecorder()
	s.mainHandler(rec, httptest.NewRequest(http.MethodGet, "/x", nil))
	if hits.Load() != 1 || rec.Body.String() != "from origin" {
		t.Fatalf("cont: hits=%d body=%q", hits.Load(), rec.Body.String())
	}
}

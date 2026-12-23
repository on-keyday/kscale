package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
	"github.com/tetratelabs/wazero"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/on-keyday/kscale/popcache/edge"
	"github.com/on-keyday/kscale/popcache/reqlog"
)

// streamModule describes a wasm module built by build: on_request answers
// `respond`, on_response applies head, and each on_stream call sends the next of
// pieces, returning gapMs (-1 with the last one when ends, otherwise the last
// piece repeats for ever).
type streamModule struct {
	req    []edge.DiffData // on_request's changes, besides the respond
	head   []edge.DiffData
	pieces []string
	gapMs  int32
	ends   bool
	spins  bool          // on_stream never returns
	noHook bool          // no on_stream export
	pulls  bool          // on_request asks for the request body first
	late   bool          // on_response does instead
	deny   bool          // on_request answers deny, not respond
	budget time.Duration // the compute budget, if not the usual one
}

const finishedLog = "on_finish ran"

func leb(v int64) []byte {
	var out []byte
	for {
		b := byte(v & 0x7f)
		v >>= 7
		if (v == 0 && b&0x40 == 0) || (v == -1 && b&0x40 != 0) {
			return append(out, b)
		}
		out = append(out, b|0x80)
	}
}

func uleb(v int) []byte { return binary.AppendUvarint(nil, uint64(v)) }

func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

// vec is a wasm vector: a count and the items.
func vec(items ...[]byte) []byte { return cat(uleb(len(items)), cat(items...)) }

// sized is a byte string with its length in front.
func sized(b []byte) []byte { return cat(uleb(len(b)), b) }

func (m streamModule) build(t *testing.T) []byte {
	t.Helper()
	changeSet := func(d ...edge.DiffData) []byte {
		cs := &edge.ChangeSet{}
		if !cs.SetDiff(d) {
			t.Fatal("too many diffs")
		}
		b, err := cs.Append(nil)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var data []byte
	place := func(b []byte) (ptrLen []byte) { // i32.const ptr, i32.const len
		p := len(data)
		data = append(data, b...)
		return cat([]byte{0x41}, leb(int64(p)), []byte{0x41}, leb(int64(len(b))))
	}
	const changeReq, changeResp, logOut, getBody = 0, 1, 2, 3    // imported functions
	call := func(f byte) []byte { return []byte{0x10, f, 0x1a} } // call f; drop
	body := func(code ...[]byte) []byte { return sized(cat([]byte{0}, cat(code...), []byte{0x0b})) }

	var pull []byte
	var latePull []byte
	getRequestBody := cat([]byte{0x41, 0, 0x41, 0}, call(getBody)) // get_request_body(0, 0)
	if m.pulls {
		pull = getRequestBody
	}
	if m.late {
		latePull = getRequestBody
	}
	route := edge.Routing_Respond
	if m.deny {
		route = edge.Routing_Deny
	}
	onRequest := body(pull, place(changeSet(append(m.req, routingDiff(route))...)), call(changeReq))
	onResponse := body(latePull, place(changeSet(m.head...)), call(changeResp))
	onFinish := body([]byte{0x41, byte(edge.LogLevel_INFO)}, place([]byte(finishedLog)), call(logOut))

	// on_stream: for every piece but the last: if n == i { n = i+1; send; return gap }
	var stream []byte
	last := len(m.pieces) - 1
	for i, p := range m.pieces {
		send := cat(place(changeSet(bodyDiff(p))), call(changeResp))
		if i < last {
			stream = cat(stream,
				[]byte{0x23, 0, 0x41}, leb(int64(i)), []byte{0x46, 0x04, 0x40}, // global.get 0; i32.eq; if
				[]byte{0x41}, leb(int64(i+1)), []byte{0x24, 0}, // global.set 0
				send, []byte{0x41}, leb(int64(m.gapMs)), []byte{0x0f, 0x0b}) // return; end
			continue
		}
		ret := int64(m.gapMs)
		if m.ends {
			ret = -1
		}
		stream = cat(stream, send, []byte{0x41}, leb(ret))
	}
	if m.spins {
		stream = []byte{0x03, 0x40, 0x0c, 0, 0x0b, 0x41, 0} // loop br 0 end; i32.const 0
	}

	imp := func(name string, typ byte) []byte {
		return cat(sized([]byte("kscale")), sized([]byte(name)), []byte{0, typ})
	}
	exports := [][]byte{
		cat(sized([]byte("memory")), []byte{2, 0}),
		cat(sized([]byte("on_request")), []byte{0, 4}),
		cat(sized([]byte("on_response")), []byte{0, 5}),
		cat(sized([]byte("on_finish")), []byte{0, 6}),
	}
	if !m.noHook {
		exports = append(exports, cat(sized([]byte("on_stream")), []byte{0, 7}))
	}
	section := func(id byte, content []byte) []byte { return cat([]byte{id}, sized(content)) }
	const i32 = 0x7f
	return cat([]byte("\x00asm\x01\x00\x00\x00"),
		section(1, vec([]byte{0x60, 0, 0}, []byte{0x60, 0, 1, i32}, []byte{0x60, 2, i32, i32, 1, i32}, []byte{0x60, 3, i32, i32, i32, 1, i32})),
		section(2, vec(imp("change_request_info", 2), imp("change_response_info", 2), imp("log_output", 3), imp("get_request_body", 2))),
		section(3, vec([]byte{0}, []byte{0}, []byte{0}, []byte{1})),
		section(5, vec(cat([]byte{0}, uleb(len(data)/65536+1)))),
		section(6, vec([]byte{i32, 1, 0x41, 0, 0x0b})),
		section(7, vec(exports...)),
		section(10, vec(onRequest, onResponse, onFinish, body(stream))),
		section(11, vec(cat([]byte{0, 0x41, 0, 0x0b}, sized(data)))),
	)
}

func sseHead() []edge.DiffData {
	return []edge.DiffData{routingDiff(edge.Routing_Stream), fieldDiff("Content-Type", "text/event-stream"), bodyDiff(": hi\n\n")}
}

// trackedEdge counts the module instances that are started and not yet closed.
type trackedEdge struct {
	edge.EdgeComputer
	open  atomic.Int32
	steps atomic.Int32 // on_stream calls
	mu    sync.Mutex
	errs  []error
}

func (e *trackedEdge) StartRequest(ctx context.Context, r *http.Request) (uint64, error) {
	id, err := e.EdgeComputer.StartRequest(ctx, r)
	if err == nil {
		e.open.Add(1)
	}
	return id, err
}

func (e *trackedEdge) ProcessStream(ctx context.Context, id uint64) (edge.StreamStep, error) {
	e.steps.Add(1)
	return e.EdgeComputer.ProcessStream(ctx, id)
}

func (e *trackedEdge) FinishRequest(ctx context.Context, id uint64) error {
	err := e.EdgeComputer.FinishRequest(ctx, id)
	e.mu.Lock()
	e.errs = append(e.errs, err)
	e.mu.Unlock()
	e.open.Add(-1)
	return err
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuffer) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

type streamFixture struct {
	*Server
	edge    *trackedEdge
	wasm    []byte
	log     *lockedBuffer // the server's and the module's log
	sink    *handlerSink
	handler http.Handler
}

func streamSpec(answers bool) edge.ModuleSpec {
	return edge.ModuleSpec{ID: 1, Method: "*", Path: "/", MatchType: edge.MatchTypePrefix, FilePath: "m.wasm", Answers: answers}
}

func newStreamFixture(t *testing.T, m streamModule, lim streamLimits) *streamFixture {
	t.Helper()
	ctx := context.Background()
	f := &streamFixture{log: &lockedBuffer{}, sink: &handlerSink{}}
	logger := slog.New(slog.NewTextHandler(f.log, nil))
	rt := wazero.NewRuntimeWithConfig(ctx, wazero.NewRuntimeConfig().WithCloseOnContextDone(true)) // as NewServer
	budget := 5 * time.Second                                                                      // of real time: a busy machine must not spend it
	if m.spins {
		budget = 100 * time.Millisecond
	}
	if m.budget != 0 {
		budget = m.budget
	}
	ec, err := edge.NewEdgeComputing(rt, budget, logger, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ec.Close() })
	f.wasm = m.build(t)
	if err := ec.Register(ctx, streamSpec(true), f.wasm); err != nil {
		t.Fatal(err)
	}
	f.edge = &trackedEdge{EdgeComputer: ec}
	s, hits := serverWithEdge(t, f.edge)
	t.Cleanup(func() {
		if n := hits.Load(); n != 0 {
			t.Errorf("origin called %d times", n)
		}
	})
	if lim != (streamLimits{}) && lim.requestTime == 0 {
		lim.requestTime = defaultStreamLimits.requestTime
	}
	s.logger, s.streamLimits = logger, lim
	f.Server = s
	f.handler = s.guardBodies(reqlog.Middleware(http.HandlerFunc(s.mainHandler), reqlog.Options{Node: "t", Sink: f.sink}))
	return f
}

// waitDone waits until every instance is closed and every slot given back. Closing
// a TLS connection whose client does not read takes crypto/tls 5s by itself.
func (f *streamFixture) waitDone(t *testing.T) {
	t.Helper()
	for end := time.Now().Add(15 * time.Second); f.edge.open.Load() != 0 || f.openStreams.count() != 0; {
		if time.Now().After(end) {
			t.Fatalf("%d instances and %d streams left", f.edge.open.Load(), f.openStreams.count())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// record waits for the request log's i-th record: it is written after the
// instance is closed.
func (f *streamFixture) record(t *testing.T, i int) reqlog.Record {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		f.sink.mu.Lock()
		recs := f.sink.recs
		f.sink.mu.Unlock()
		if len(recs) > i {
			return recs[i]
		}
	}
	t.Fatal("no request record")
	return reqlog.Record{}
}

// wantRecord checks how the request log tells the i-th request ended.
func (f *streamFixture) wantRecord(t *testing.T, i, status int, handler string) {
	t.Helper()
	if r := f.record(t, i); r.Status != status || r.Handler != handler {
		t.Errorf("request log: %d by %q, want %d by %q", r.Status, r.Handler, status, handler)
	}
}

// serve starts f over one protocol and returns the URL and a client for it.
func (f *streamFixture) serve(t *testing.T, proto string) (string, *http.Client) {
	t.Helper()
	if proto == "HTTP/1.1" || proto == "HTTP/2.0" {
		srv := httptest.NewUnstartedServer(f.handler)
		srv.EnableHTTP2 = proto == "HTTP/2.0"
		srv.StartTLS()
		t.Cleanup(srv.Close)
		return srv.URL, srv.Client()
	}
	cert := httptest.NewUnstartedServer(nil)
	cert.StartTLS() // only for its certificate
	defer cert.Close()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http3.Server{Handler: f.handler, TLSConfig: http3.ConfigureTLSConfig(&tls.Config{Certificates: cert.TLS.Certificates})}
	go srv.Serve(pc)
	tr := &http3.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	t.Cleanup(func() { tr.Close(); srv.Close(); pc.Close() })
	return "https://" + pc.LocalAddr().String(), &http.Client{Transport: tr}
}

var protos = []string{"HTTP/1.1", "HTTP/2.0", "HTTP/3.0"}

// Events reach the client one by one, at the module's pace, over every protocol.
func TestStreamEventsArriveOneByOne(t *testing.T) {
	const gap = 150 * time.Millisecond
	for _, proto := range protos {
		t.Run(proto, func(t *testing.T) {
			f := newStreamFixture(t, streamModule{
				head:   sseHead(),
				pieces: []string{"data: 1\n\n", "data: 2\n\n", "data: 3\n\n", "data: 4\n\n"},
				gapMs:  int32(gap.Milliseconds()), ends: true,
			}, streamLimits{})
			url, c := f.serve(t, proto)
			resp, err := c.Get(url + "/sse")
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.Proto != proto || resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "text/event-stream" {
				t.Fatalf("%s %d %v", resp.Proto, resp.StatusCode, resp.Header)
			}
			var got []string
			at := map[string]time.Time{}
			for sc := bufio.NewScanner(resp.Body); ; {
				if !sc.Scan() {
					if sc.Err() != nil {
						t.Fatalf("not a clean end: %v", sc.Err())
					}
					break
				}
				if l := sc.Text(); l != "" {
					got = append(got, l)
					at[l] = time.Now()
				}
			}
			if s := strings.Join(got, "|"); s != ": hi|data: 1|data: 2|data: 3|data: 4" {
				t.Fatalf("got %q", s)
			}
			// Three gaps lie between the first event and the last; allow for a
			// late arrival of the first.
			if d := at["data: 4"].Sub(at["data: 1"]); d < 2*gap {
				t.Errorf("first and last event %v apart, want about %v", d, 3*gap)
			}
			f.waitDone(t)
			if !strings.Contains(f.log.String(), finishedLog) {
				t.Error("on_finish did not run")
			}
			if r := f.record(t, 0); r.Handler != "wasm" || r.RespBytes != int64(len(": hi\n\n")+4*len("data: 1\n\n")) {
				t.Errorf("request log: %+v", r)
			}
		})
	}
}

// When the client leaves, the instance is closed at once, not at the next piece,
// and the module's on_finish has run.
func TestStreamClientLeaves(t *testing.T) {
	for _, proto := range protos {
		t.Run(proto, func(t *testing.T) {
			f := newStreamFixture(t, streamModule{head: sseHead(), pieces: []string{"data: x\n\n"}, gapMs: 3600_000}, streamLimits{})
			url, c := f.serve(t, proto)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url+"/sse", nil)
			resp, err := c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if _, err := io.ReadFull(resp.Body, make([]byte, len(": hi\n\ndata: x\n\n"))); err != nil {
				t.Fatal(err)
			}
			if n := f.edge.open.Load(); n != 1 {
				t.Fatalf("%d instances while open", n)
			}
			cancel()
			f.waitDone(t)
			f.wantRecord(t, 0, 200, "wasm-stream-cut:client")
			if !strings.Contains(f.log.String(), finishedLog) {
				t.Error("on_finish did not run")
			}
			f.edge.mu.Lock()
			defer f.edge.mu.Unlock()
			for _, err := range f.edge.errs {
				if err != nil {
					t.Errorf("finish: %v", err)
				}
			}
		})
	}
}

// A stream the host cuts ends as a broken answer, not as a complete one, and
// leaves no instance behind.
func TestStreamCut(t *testing.T) {
	loose := streamLimits{maxDuration: time.Minute, maxBytes: 1 << 20, maxOpen: 4, maxClient: 4}
	short, small := loose, loose
	short.maxDuration = 300 * time.Millisecond
	small.maxBytes = 100
	for _, tc := range []struct {
		name string
		mod  streamModule
		lim  streamLimits
		why  string // in the server's log
		rec  string // in the request log
	}{
		{"time, waiting", streamModule{pieces: []string{"data: x\n\n"}, gapMs: 3600_000}, short, errStreamTooLong.Error(), "time"},
		{"time, sending", streamModule{pieces: []string{"data: x\n\n"}}, short, errStreamTooLong.Error(), "time"},
		{"bytes", streamModule{pieces: []string{"data: x\n\n"}}, small, errStreamTooBig.Error(), "bytes"},
		{"compute budget of one piece", streamModule{spins: true}, loose, "failed to call on_stream", "module"},
		{"no hook", streamModule{noHook: true, pieces: []string{""}}, loose, "does not export on_stream", "module"},
	} {
		for _, proto := range protos {
			t.Run(tc.name+"/"+proto, func(t *testing.T) {
				t.Parallel()
				mod := tc.mod
				mod.head = sseHead()
				f := newStreamFixture(t, mod, tc.lim)
				url, c := f.serve(t, proto)
				start := time.Now()
				resp, err := c.Get(url + "/sse")
				var body []byte
				if err == nil {
					defer resp.Body.Close()
					body, err = io.ReadAll(resp.Body)
				}
				if err == nil {
					t.Error("the cut stream looks complete")
				}
				// A QUIC stream reset also drops what arrived and was not read
				// yet (RFC 9000 section 3.2), here possibly even the head.
				if proto != "HTTP/3.0" && !strings.HasPrefix(string(body), ": hi\n\n") {
					t.Errorf("body %q, error %v", body, err)
				}
				if int64(len(body)) > tc.lim.maxBytes {
					t.Errorf("%d bytes, limit %d", len(body), tc.lim.maxBytes)
				}
				if d := time.Since(start); d > 10*time.Second {
					t.Errorf("cut after %v", d)
				}
				f.waitDone(t)
				if !strings.Contains(f.log.String(), tc.why) {
					t.Errorf("log lacks %q:\n%s", tc.why, f.log.String())
				}
				f.wantRecord(t, 0, 200, "wasm-stream-cut:"+tc.rec)
			})
		}
	}
}

// A client that does not read blocks the write; the time limit still holds.
func TestStreamCutWhileClientDoesNotRead(t *testing.T) {
	for _, proto := range protos {
		t.Run(proto, func(t *testing.T) {
			t.Parallel()
			f := newStreamFixture(t, streamModule{head: sseHead(), pieces: []string{strings.Repeat("x", 1<<20)}},
				streamLimits{maxDuration: 500 * time.Millisecond, maxBytes: 1 << 40, maxOpen: 1, maxClient: 1})
			url, c := f.serve(t, proto)
			resp, err := c.Get(url + "/sse")
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			f.waitDone(t)
			f.wantRecord(t, 0, 200, "wasm-stream-cut:time")
		})
	}
}

// Over the number of open streams a new one is refused; a slot that comes free
// is usable again.
func TestStreamMaxOpen(t *testing.T) {
	for name, lim := range map[string]streamLimits{
		"node":   {maxDuration: time.Minute, maxBytes: 1 << 20, maxOpen: 1, maxClient: 9},
		"client": {maxDuration: time.Minute, maxBytes: 1 << 20, maxOpen: 9, maxClient: 1},
	} {
		t.Run(name, func(t *testing.T) { testStreamMaxOpen(t, lim, name) })
	}
}

func testStreamMaxOpen(t *testing.T, lim streamLimits, name string) {
	f := newStreamFixture(t, streamModule{head: sseHead(), pieces: []string{"data: x\n\n"}, gapMs: 3600_000}, lim)
	url, c := f.serve(t, "HTTP/2.0")
	if err := f.edge.Register(context.Background(), streamSpec(false), f.wasm); err != nil {
		t.Fatal(err)
	}
	open := func() *http.Response {
		resp, err := c.Get(url + "/sse")
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	first := open()
	second := open()
	if first.StatusCode != 200 || second.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("status %d, %d", first.StatusCode, second.StatusCode)
	}
	second.Body.Close()
	// A module that answers every request: the connection breaks, no host answer.
	if err := f.edge.Register(context.Background(), streamSpec(true), f.wasm); err != nil {
		t.Fatal(err)
	}
	if resp, err := c.Get(url + "/sse"); err == nil {
		resp.Body.Close()
		t.Errorf("refused stream of an answers module: status %d", resp.StatusCode)
	}
	f.wantRecord(t, 0, 503, "wasm-stream-refused:"+name)
	f.wantRecord(t, 1, 0, "wasm-stream-refused:"+name) // nothing was sent
	first.Body.Close()
	f.waitDone(t)
	third := open()
	if third.StatusCode != 200 {
		t.Errorf("after one ended: %d", third.StatusCode)
	}
	third.Body.Close()
	f.waitDone(t)
}

// startReal runs f's module on a Server made by NewServer, with its own listeners,
// and returns their addresses. Without tls only HTTP is served.
func (f *streamFixture) startReal(t *testing.T, withTLS bool, byteTimeout time.Duration) (httpAddr, httpsAddr string) {
	t.Helper()
	free := func() string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		return l.Addr().String()
	}
	conf := Config{OriginURL: "http://127.0.0.1:1", InsecureListenAddr: free(), SecureListenAddr: free(), HTTP3ListenAddr: "127.0.0.1:0"}
	wait := conf.InsecureListenAddr
	if withTLS {
		dir := t.TempDir()
		writeTestCert(t, dir)
		root, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { root.Close() })
		conf.FileDir, conf.ServerCertFile, conf.ServerKeyFile = root, "cert.pem", "key.pem"
		wait = conf.SecureListenAddr
	}
	s, err := NewServer(conf, f.Server.logger)
	if err != nil {
		t.Fatal(err)
	}
	s.ec.Close()
	s.ec, s.streamLimits = f.edge, f.Server.streamLimits
	s.connTimeouts, s.connLimits, s.bodyLimits = f.Server.connTimeouts, f.Server.connLimits, f.Server.bodyLimits
	s.SetRequestLog(f.sink, "t")
	if s.http2WriteByteTimeout <= 0 {
		t.Error("NewServer sets no HTTP/2 write timeout")
	}
	s.http2WriteByteTimeout = byteTimeout
	f.Server = s
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := s.Start(ctx); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if c, err := net.Dial("tcp", wait); err == nil {
			c.Close()
			return conf.InsecureListenAddr, conf.SecureListenAddr
		}
		if time.Now().After(end) {
			t.Fatal("the server does not listen")
		}
	}
}

func writeTestCert(t *testing.T, dir string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"edge.test"}}
	cert, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string]*pem.Block{"cert.pem": {Type: "CERTIFICATE", Bytes: cert}, "key.pem": {Type: "PRIVATE KEY", Bytes: keyDER}} {
		if err := os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// Stopping the server ends the open streams: http.Server.Shutdown alone waits
// for them.
func TestStreamEndsWithServer(t *testing.T) {
	f := newStreamFixture(t, streamModule{head: sseHead(), pieces: []string{"data: x\n\n"}, gapMs: 3600_000}, streamLimits{})
	addr, _ := f.startReal(t, false, time.Minute)
	resp, err := http.Get("http://" + addr + "/sse")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	f.Stop()
	f.waitDone(t)
	if !strings.Contains(f.log.String(), errServerStopping.Error()) {
		t.Error(f.log.String())
	}
}

// An HTTP/2 client that stops reading its TCP connection, while its flow-control
// windows are wide open, does not hold the instance: the stream's own write
// deadline cannot reach it.
func TestStreamHTTP2ClientStopsReadingTCP(t *testing.T) {
	f := newStreamFixture(t, streamModule{head: sseHead(), pieces: []string{strings.Repeat("x", 1<<20)}},
		streamLimits{maxDuration: 500 * time.Millisecond, maxBytes: 1 << 40, maxOpen: 1, maxClient: 1})
	_, addr := f.startReal(t, true, time.Second)
	conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var head bytes.Buffer
	enc := hpack.NewEncoder(&head)
	for _, h := range [][2]string{{":method", "GET"}, {":scheme", "https"}, {":authority", "edge.test"}, {":path", "/sse"}} {
		enc.WriteField(hpack.HeaderField{Name: h[0], Value: h[1]})
	}
	io.WriteString(conn, http2.ClientPreface)
	fr := http2.NewFramer(conn, conn)
	fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1<<31 - 1})
	fr.WriteWindowUpdate(0, 1<<30)
	if err := fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: head.Bytes(), EndStream: true, EndHeaders: true}); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(5 * time.Second); f.edge.steps.Load() == 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the stream did not start")
		}
	}
	f.waitDone(t)
}

func TestClientKey(t *testing.T) {
	for addr, want := range map[string]string{
		"203.0.113.7:1":          "203.0.113.7/32",
		"[::ffff:203.0.113.7]:1": "203.0.113.7/32",
		"[2001:db8:1:2:3::4]:1":  "2001:db8:1:2::/64",
	} {
		if got := clientKey(addr).String(); got != want {
			t.Errorf("%s: %s, want %s", addr, got, want)
		}
	}
}

// A request body that never comes to its end does not hold the instance, also
// when the module put another body in its place.
func TestStreamRequestBodyStalls(t *testing.T) {
	for name, req := range map[string][]edge.DiffData{"as sent": nil, "replaced": {bodyDiff("other")}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			lim := defaultStreamLimits
			lim.requestTime = 300 * time.Millisecond
			f := newStreamFixture(t, streamModule{req: req, head: sseHead(), pieces: []string{"data: x\n\n"}, gapMs: 3600_000}, lim)
			url, _ := f.serve(t, "HTTP/1.1")
			conn, err := tls.Dial("tcp", strings.TrimPrefix(url, "https://"), &tls.Config{InsecureSkipVerify: true})
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			// The request log itself reads the first 64 KiB before the module starts.
			io.WriteString(conn, "POST /sse HTTP/1.1\r\nHost: edge.test\r\nContent-Length: 70000\r\n\r\n"+strings.Repeat("b", 66000))
			conn.SetReadDeadline(time.Now().Add(10 * time.Second))
			if b, err := io.ReadAll(conn); err != nil || len(b) != 0 {
				t.Fatalf("not dropped: %q %v", b, err)
			}
			f.waitDone(t)
			f.wantRecord(t, 0, 0, "wasm-stream-cut:request-body")
		})
	}
}

// A POST with a body streams, stays open longer than its request may take, and
// its client leaving is noticed. The request log has read the short body to its
// end before the stream starts, the long one not.
func TestStreamPost(t *testing.T) {
	for name, size := range map[string]int{"short": 4, "long": 500 << 10} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			lim := defaultStreamLimits
			lim.requestTime = time.Second
			f := newStreamFixture(t, streamModule{head: sseHead(), pieces: []string{"data: x\n\n"}, gapMs: 3600_000}, lim)
			url, c := f.serve(t, "HTTP/1.1")
			resp, err := c.Post(url+"/sse", "text/plain", strings.NewReader(strings.Repeat("b", size)))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(resp.Body, make([]byte, len(": hi\n\ndata: x\n\n"))); err != nil {
				t.Fatal(err)
			}
			time.Sleep(lim.requestTime + 300*time.Millisecond)
			if n := f.edge.open.Load(); n != 1 {
				t.Fatalf("%d instances, want the stream still open", n)
			}
			resp.Body.Close()
			f.waitDone(t)
		})
	}
}

// A first body over the byte limit: nothing is sent, and the request log says so.
func TestStreamFirstBodyTooBig(t *testing.T) {
	f := newStreamFixture(t, streamModule{head: sseHead(), pieces: []string{"x"}},
		streamLimits{maxDuration: time.Minute, maxBytes: 3, maxOpen: 1, maxClient: 1})
	url, c := f.serve(t, "HTTP/2.0")
	if resp, err := c.Get(url + "/sse"); err == nil {
		resp.Body.Close()
		t.Errorf("status %d", resp.StatusCode)
	}
	f.wantRecord(t, 0, 0, "wasm-stream-cut:bytes")
}

// slowEdge answers with a first body and ends the stream at the first call. Its
// module reads the request body, as get_request_body does.
type slowEdge struct {
	fakeEdge
	pull bool
}

func (e *slowEdge) ProcessRequest(_ context.Context, _ uint64, _ uint32, r *http.Request) error {
	if e.pull {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			return err
		}
		r.Body.Close()
		r.Body = io.NopCloser(bytes.NewReader(b))
	}
	return nil
}

func (*slowEdge) ProcessStream(context.Context, uint64) (edge.StreamStep, error) {
	return edge.StreamStep{Chunk: []byte("end"), End: true}, nil
}

func respondHead(d ...edge.DiffData) fakeEdge {
	return fakeEdge{reqDiffs: []edge.DiffData{routingDiff(edge.Routing_Respond)}, respDiffs: append(d, routingDiff(edge.Routing_Stream))}
}

// The time limit for the request does not count while the answer is sent: a
// client may take longer than that for the first body.
func TestStreamSlowFirstBody(t *testing.T) {
	const size = 32 << 20 // more than the socket buffers hold
	s, _ := serverWithEdge(t, &slowEdge{fakeEdge: respondHead(bodyDiff(strings.Repeat("x", size)))})
	s.streamLimits = streamLimits{maxDuration: time.Minute, maxBytes: 1 << 30, maxOpen: 1, maxClient: 1, requestTime: 300 * time.Millisecond}
	srv := httptest.NewServer(http.HandlerFunc(s.mainHandler))
	defer srv.Close()
	for _, req := range []string{
		"GET /sse HTTP/1.1\r\nHost: edge.test\r\n\r\n",
		"POST /sse HTTP/1.1\r\nHost: edge.test\r\nContent-Length: 4\r\n\r\nbody",
	} {
		conn, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		io.WriteString(conn, req)
		time.Sleep(time.Second)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		if n, err := io.Copy(io.Discard, resp.Body); err != nil || n != size+3 {
			t.Errorf("%.4s: %d bytes, %v", req, n, err)
		}
	}
}

// A request body the module has read, and closed, does not trouble the stream.
func TestStreamAfterModuleReadBody(t *testing.T) {
	for _, proto := range protos {
		t.Run(proto, func(t *testing.T) {
			s, _ := serverWithEdge(t, &slowEdge{fakeEdge: respondHead(), pull: true})
			f := &streamFixture{handler: http.HandlerFunc(s.mainHandler)}
			url, c := f.serve(t, proto)
			resp, err := c.Post(url, "text/plain", strings.NewReader(strings.Repeat("b", 100<<10)))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if b, err := io.ReadAll(resp.Body); err != nil || string(b) != "end" {
				t.Errorf("%q %v", b, err)
			}
		})
	}
}

// A length or framing the module gives, in any case of letters, does not reach
// the client: it would cut the stream, or make a complete one look cut.
func TestStreamDropsLength(t *testing.T) {
	for _, proto := range protos {
		for _, d := range [][]edge.DiffData{
			{fieldDiff("Content-Length", "6")}, // of the first body
			{fieldDiff("Content-Length", "9999")},
			{fieldDiff("content-length", "6"), fieldDiff("CONTENT-LENGTH", "9999")},
			{fieldDiff("Transfer-Encoding", "identity")},
			{fieldDiff("transfer-encoding", "gzip")},
		} {
			f := newStreamFixture(t, streamModule{head: append(sseHead(), d...), pieces: []string{"data: 1\n\n", "data: 2\n\n"}, ends: true}, streamLimits{})
			url, c := f.serve(t, proto)
			resp, err := c.Get(url + "/sse")
			if err != nil {
				t.Errorf("%s %v: %v", proto, d[0].Field(), err)
				continue
			}
			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil || string(body) != ": hi\n\ndata: 1\n\ndata: 2\n\n" || resp.ContentLength != -1 {
				t.Errorf("%s %s: %q, %v, length %d", proto, d[0].Field().Key.Data, body, err, resp.ContentLength)
			}
			for k := range resp.Header {
				if strings.EqualFold(k, "Content-Length") || strings.EqualFold(k, "Transfer-Encoding") {
					t.Errorf("%s: header %s", proto, k)
				}
			}
			f.waitDone(t)
			f.wantRecord(t, 0, 200, "wasm")
		}
	}
}

// A module that is replaced while one of its streams is open: the stream goes on
// with the old instance.
func TestStreamSurvivesReRegister(t *testing.T) {
	m := streamModule{head: sseHead(), pieces: []string{"data: 1\n\n", "data: 2\n\n", "data: 3\n\n"}, gapMs: 200, ends: true}
	f := newStreamFixture(t, m, streamLimits{})
	url, c := f.serve(t, "HTTP/1.1")
	resp, err := c.Get(url + "/sse")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	other := streamModule{head: sseHead(), pieces: []string{"data: other\n\n"}, ends: true}
	if err := f.edge.Register(context.Background(), streamSpec(true), other.build(t)); err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil || string(body) != ": hi\n\ndata: 1\n\ndata: 2\n\ndata: 3\n\n" {
		t.Fatalf("%q %v", body, err)
	}
	f.waitDone(t)
}

// The connection a stream ended cleanly on serves the next request also after the
// stream's time limit: its write deadline does not stay behind.
func TestStreamLeavesNoDeadline(t *testing.T) {
	f := newStreamFixture(t, streamModule{head: sseHead(), pieces: []string{"data: x\n\n"}, ends: true},
		streamLimits{maxDuration: time.Second, maxBytes: 1 << 20, maxOpen: 1, maxClient: 1})
	plain := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/plain" {
			io.WriteString(w, "ok")
			return
		}
		f.Server.mainHandler(w, r)
	})
	srv := httptest.NewServer(plain)
	defer srv.Close()
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	br := bufio.NewReader(conn)
	for i, path := range []string{"/sse", "/plain"} {
		if i == 1 {
			time.Sleep(time.Second + streamWriteGrace + 100*time.Millisecond)
		}
		io.WriteString(conn, "GET "+path+" HTTP/1.1\r\nHost: edge.test\r\n\r\n")
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if _, err := io.ReadAll(resp.Body); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
	}
}

// An answer without a body (HEAD, 204) is the head only: no on_stream call, no
// length made from the first body, none of the module's.
func TestStreamWithoutBody(t *testing.T) {
	for name, tc := range map[string]struct {
		method string
		status uint16
	}{"HEAD": {http.MethodHead, 200}, "204": {http.MethodGet, 204}} {
		t.Run(name, func(t *testing.T) {
			head := append(sseHead(), statusDiff(tc.status), fieldDiff("Content-Length", "6"))
			f := newStreamFixture(t, streamModule{head: head, pieces: []string{"data: x\n\n"}, ends: true}, streamLimits{})
			url, c := f.serve(t, "HTTP/1.1")
			req, _ := http.NewRequest(tc.method, url+"/sse", nil)
			resp, err := c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != int(tc.status) || resp.Header.Get("Content-Type") != "text/event-stream" && tc.status == 200 {
				t.Errorf("%d %v", resp.StatusCode, resp.Header)
			}
			if cl := resp.Header.Get("Content-Length"); cl != "" {
				t.Errorf("Content-Length %s for a stream", cl)
			}
			f.waitDone(t)
			if n := f.edge.steps.Load(); n != 0 {
				t.Errorf("on_stream ran %d times", n)
			}
			f.wantRecord(t, 0, int(tc.status), "wasm")
		})
	}
}

// abortingEdge's module aborts on its first piece.
type abortingEdge struct{ fakeEdge }

func (abortingEdge) ProcessStream(context.Context, uint64) (edge.StreamStep, error) {
	return edge.StreamStep{}, edge.ErrStreamAborted
}

func TestStreamModuleAborts(t *testing.T) {
	s, _ := serverWithEdge(t, &abortingEdge{fakeEdge{reqDiffs: []edge.DiffData{routingDiff(edge.Routing_Respond)}, respDiffs: sseHead()}})
	srv := httptest.NewServer(http.HandlerFunc(s.mainHandler))
	defer srv.Close()
	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if _, err := io.ReadAll(resp.Body); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("err = %v, want a broken body", err)
	}
}

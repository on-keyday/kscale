package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/on-keyday/kscale/popcache/edge"
	"github.com/on-keyday/kscale/popcache/reqlog"
)

// respondModule answers every request with body.
func respondModule(body string) streamModule {
	return streamModule{head: []edge.DiffData{bodyDiff(body)}, pieces: []string{"x"}}
}

// connRecord waits for the record of the connection from local.
func (f *streamFixture) connRecord(t *testing.T, local net.Addr) reqlog.Record {
	t.Helper()
	port := local.(*net.TCPAddr).Port
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		f.sink.mu.Lock()
		recs := f.sink.recs
		f.sink.mu.Unlock()
		for _, r := range recs {
			if r.Kind == reqlog.KindConn && r.SrcPort == port {
				return r
			}
		}
	}
	t.Error("no connection record")
	return reqlog.Record{Conn: &reqlog.ConnInfo{}}
}

func h2Get(conn net.Conn) error {
	var head bytes.Buffer
	enc := hpack.NewEncoder(&head)
	for _, h := range [][2]string{{":method", "GET"}, {":scheme", "https"}, {":authority", "edge.test"}, {":path", "/"}} {
		enc.WriteField(hpack.HeaderField{Name: h[0], Value: h[1]})
	}
	return http2.NewFramer(conn, conn).WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: head.Bytes(), EndStream: true, EndHeaders: true})
}

// A connection whose client goes silent is closed, at whatever point that is, and
// recorded with what it sent.
func TestSilentConnectionsAreClosed(t *testing.T) {
	// Long enough that a busy machine gets every handshake and request done in time:
	// which limit ends a connection depends on it.
	const header, idle = 3 * time.Second, 4 * time.Second
	const hello = "GET / HTTP/1.1\r\nHost: edge.test\r\n"
	f := newStreamFixture(t, respondModule("ok"), streamLimits{})
	f.Server.connTimeouts = connTimeouts{header: header, idle: idle}
	httpAddr, httpsAddr := f.startReal(t, true, time.Minute)
	preface := func(c net.Conn) {
		io.WriteString(c, http2.ClientPreface)
		http2.NewFramer(c, c).WriteSettings()
	}
	t.Run("group", func(t *testing.T) {
		for name, tc := range map[string]struct {
			alpn     string // "" = no TLS
			plain    bool   // to the HTTP listener
			send     func(net.Conn)
			requests int64
			min      time.Duration
			sent     string // what the record must hold
			leaves   bool   // the client closes when the server says GOAWAY
		}{
			"no ClientHello":             {send: func(net.Conn) {}, min: header},
			"half a ClientHello":         {send: func(c net.Conn) { c.Write([]byte("\x16\x03\x01")) }, min: header, sent: "\x16\x03\x01"},
			"HTTP/1.1 no request":        {alpn: "http/1.1", send: func(net.Conn) {}, min: header},
			"HTTP/1.1 half request":      {alpn: "http/1.1", send: func(c net.Conn) { io.WriteString(c, hello) }, min: header, sent: hello},
			"HTTP/1.1 idle":              {alpn: "http/1.1", send: func(c net.Conn) { io.WriteString(c, hello+"\r\n") }, requests: 1, min: idle, sent: hello},
			"HTTP/2 no request":          {alpn: "h2", send: preface, min: idle, sent: "PRI * HTTP/2.0"},
			"HTTP/2 idle":                {alpn: "h2", send: func(c net.Conn) { preface(c); h2Get(c) }, requests: 1, min: idle, sent: "PRI * HTTP/2.0"},
			"HTTP/2 idle, client leaves": {alpn: "h2", send: preface, min: idle, sent: "PRI * HTTP/2.0", leaves: true},
			"plain no request":           {plain: true, send: func(net.Conn) {}, min: header},
			"plain idle":                 {plain: true, send: func(c net.Conn) { io.WriteString(c, hello+"\r\n") }, requests: 1, min: idle, sent: hello},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				addr := httpsAddr
				if tc.plain {
					addr = httpAddr
				}
				// What the limit took, from before the dial: the server's own timer
				// starts when it accepts, which is after the dial returns, so a
				// connection that the limit ended cannot close in less than it.
				start := time.Now()
				conn, err := net.Dial("tcp", addr)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				if tc.alpn != "" {
					tc := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{tc.alpn}})
					if err := tc.Handshake(); err != nil {
						t.Fatal(err)
					}
					conn = tc
				}
				tc.send(conn)
				conn.SetReadDeadline(start.Add(30 * time.Second))
				if tc.leaves {
					for fr := http2.NewFramer(nil, conn); ; {
						f, err := fr.ReadFrame()
						if err != nil {
							t.Fatal(err)
						}
						if f.Header().Type == http2.FrameGoAway {
							break
						}
					}
					conn.Close()
				}
				_, err = io.Copy(io.Discard, conn)
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					t.Fatal("still open")
				}
				if took := time.Since(start); took < tc.min {
					t.Errorf("closed after %v", took)
				}
				r := f.connRecord(t, conn.LocalAddr())
				got := r.Conn.FirstBytes
				if tc.alpn != "" {
					got = r.Conn.TLSFirstBytes
				}
				if r.Conn.Requests != tc.requests || !strings.HasPrefix(string(got), tc.sent) || got == nil {
					t.Errorf("recorded %d requests, %q", r.Conn.Requests, got)
				}
			})
		}
	})
	m := f.connStat.GetMetrics()
	if m.ConnsTimeoutHandshakeTotal != 2 || m.ConnsTimeoutHeaderTotal != 3 || m.ConnsTimeoutIdleTotal != 5 {
		t.Errorf("counted %d handshake, %d header, %d idle, want 2, 3, 5",
			m.ConnsTimeoutHandshakeTotal, m.ConnsTimeoutHeaderTotal, m.ConnsTimeoutIdleTotal)
	}
	if n := f.openConns.count(); n != 0 {
		t.Errorf("%d connections counted as open", n)
	}
}

// An answer that takes longer than every one of the limits arrives in full, also
// one to a request with a body.
func TestAnswerOutlastsLimits(t *testing.T) {
	const ms = time.Millisecond
	f := newStreamFixture(t, streamModule{head: sseHead(), pieces: []string{"1", "2", "3", "4"}, gapMs: 1000, ends: true}, streamLimits{})
	f.Server.connTimeouts = connTimeouts{header: 2000 * ms, idle: 2000 * ms}
	f.Server.bodyLimits = bodyLimits{grace: 2000 * ms, minRate: 500, pull: 2000 * ms}
	httpAddr, httpsAddr := f.startReal(t, true, time.Minute)
	for _, base := range []string{"http://" + httpAddr, "https://" + httpsAddr} {
		for _, h2 := range []bool{false, true} {
			for _, body := range []string{"", "short", strings.Repeat("b", 100<<10)} {
				tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: h2}
				if h2 && !strings.HasPrefix(base, "https") {
					continue
				}
				t.Run(fmt.Sprintf("%.5s h2=%v %d", base, h2, len(body)), func(t *testing.T) {
					t.Parallel()
					defer tr.CloseIdleConnections()
					resp, err := (&http.Client{Transport: tr}).Post(base+"/", "text/plain", strings.NewReader(body))
					if err != nil {
						t.Fatal(err)
					}
					defer resp.Body.Close()
					if b, err := io.ReadAll(resp.Body); err != nil || string(b) != ": hi\n\n1234" || (resp.ProtoMajor == 2) != h2 {
						t.Errorf("%s %q %v", resp.Proto, b, err)
					}
				})
			}
		}
	}
}

// slowBody sends head, then n times part every gap, and then nothing more until it
// is closed; the body ends there only if ends.
func slowBody(t *testing.T, head int, part, n int, gap time.Duration, ends bool) *io.PipeReader {
	pr, pw := io.Pipe()
	t.Cleanup(func() { pr.Close() })
	go func() {
		pw.Write(bytes.Repeat([]byte("b"), head))
		for range n {
			time.Sleep(gap)
			if _, err := pw.Write(bytes.Repeat([]byte("b"), part)); err != nil {
				return
			}
		}
		if ends {
			pw.Close()
		}
	}()
	return pr
}

// A client that sends its request body too slowly loses the request, and the wasm
// instance is freed; one that is slow but keeps to the limits is served. The request
// log reads the first 64 KiB before the module starts.
func TestSlowRequestBody(t *testing.T) {
	const ms = time.Millisecond
	const started = 70 << 10
	for name, tc := range map[string]struct {
		body   func(t *testing.T) *io.PipeReader
		grace  time.Duration
		pull   time.Duration
		noPull bool // on_request does not read the body
		late   bool // on_response does
		deny   bool // on_request answers deny
		served bool
	}{
		"stalls at once":      {body: func(t *testing.T) *io.PipeReader { return slowBody(t, 1, 0, 0, 0, false) }, grace: 400 * ms, pull: time.Minute},
		"stalls":              {body: func(t *testing.T) *io.PipeReader { return slowBody(t, started, 0, 0, 0, false) }, grace: 400 * ms, pull: time.Minute},
		"trickles":            {body: func(t *testing.T) *io.PipeReader { return slowBody(t, started, 1, 1000, 50*ms, false) }, grace: 400 * ms, pull: time.Minute},
		"module waits long":   {body: func(t *testing.T) *io.PipeReader { return slowBody(t, started, 1000, 1000, 50*ms, false) }, grace: 5 * time.Second, pull: 500 * ms},
		"slow within limits":  {body: func(t *testing.T) *io.PipeReader { return slowBody(t, started, 1000, 20, 150*ms, true) }, grace: 2000 * ms, pull: time.Minute, served: true},
		"module does not ask": {body: func(t *testing.T) *io.PipeReader { return slowBody(t, started, 0, 0, 0, false) }, grace: 2000 * ms, pull: time.Minute, noPull: true, served: true},
		"module asks late":    {body: func(t *testing.T) *io.PipeReader { return slowBody(t, started, 0, 0, 0, false) }, grace: 1500 * ms, pull: time.Minute, noPull: true, late: true},
		"module denies":       {body: func(t *testing.T) *io.PipeReader { return slowBody(t, started, 0, 0, 0, false) }, grace: 1500 * ms, pull: time.Minute, noPull: true, late: true, deny: true},
	} {
		for _, proto := range protos {
			for _, answers := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/answers=%v", name, proto, answers), func(t *testing.T) {
					t.Parallel()
					// More than net/http buffers, so the head goes out inside the handler.
					want := strings.Repeat("x", 10<<10)
					m := respondModule(want)
					m.pulls, m.late, m.deny = !tc.noPull, tc.late, tc.deny
					m.budget = 2000 * ms // of compute: less than the slow body takes
					f := newStreamFixture(t, m, streamLimits{})
					f.Server.bodyLimits = bodyLimits{grace: tc.grace, minRate: 500, pull: tc.pull}
					if err := f.edge.Register(context.Background(), streamSpec(answers), f.wasm); err != nil {
						t.Fatal(err)
					}
					base, c := f.serve(t, proto)
					var resp *http.Response
					var err error
					var got []byte
					body, done := tc.body(t), make(chan struct{})
					go func() {
						defer close(done)
						if resp, err = c.Post(base+"/", "text/plain", body); err == nil {
							defer resp.Body.Close()
							got, err = io.ReadAll(resp.Body)
						}
					}()
					if r := f.record(t, 0); !r.BodyTruncated {
						t.Error("the part of the body on record passes for all of it")
					}
					f.waitDone(t)
					log := f.log.String()
					if ran := strings.Contains(log, finishedLog); ran == (name == "stalls at once") {
						t.Errorf("on_finish ran: %v", ran) // it does when on_request did
					}
					if tc.late && !strings.Contains(log, "Failed to process response") {
						t.Error("on_response did not wait for the body")
					}
					if !tc.served {
						// Go's HTTP/1 client reports the lost connection only after its body.
						time.AfterFunc(time.Second, func() { body.Close() })
					}
					select {
					case <-done:
					case <-time.After(20 * time.Second):
						t.Fatal("the client waits")
					}
					timeouts := f.connStat.GetMetrics().RequestBodyTimeoutsTotal
					switch {
					case tc.served:
						if err != nil || resp.StatusCode != 200 || string(got) != want || timeouts != 0 {
							t.Fatalf("%v %v, %d bytes, %d timeouts; log: %s", resp, err, len(got), timeouts, f.log)
						}
						f.wantRecord(t, 0, 200, "wasm")
					case answers: // dropped, as always when the module gives no answer
						if resp != nil {
							t.Errorf("status %d", resp.StatusCode)
						}
						f.wantRecord(t, 0, 0, "body-timeout")
					default:
						if resp == nil || resp.StatusCode != http.StatusRequestTimeout {
							t.Errorf("%v %v", resp, err)
						} else if len(got) != 0 || resp.Header.Get("Content-Type") != "" {
							t.Errorf("a part of the module's answer: %v %q", resp.Header, got)
						}
						f.wantRecord(t, 0, 408, "body-timeout")
					}
					if !tc.served && timeouts != 1 {
						t.Errorf("%d timeouts counted", timeouts)
					}
				})
			}
		}
	}
}

// A chunked body that lacks only its last line end: net/http reports that as a broken
// trailer, not as a timeout. The module must not take it for an empty body.
func TestStalledChunkedEnd(t *testing.T) {
	m := respondModule("ok")
	m.pulls = true
	f := newStreamFixture(t, m, streamLimits{})
	f.Server.bodyLimits = bodyLimits{grace: 300 * time.Millisecond, minRate: 500, pull: time.Minute}
	if err := f.edge.Register(context.Background(), streamSpec(false), f.wasm); err != nil {
		t.Fatal(err)
	}
	base, _ := f.serve(t, "HTTP/1.1")
	conn, err := tls.Dial("tcp", strings.TrimPrefix(base, "https://"), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	const size = 70 << 10 // more than the request log reads
	fmt.Fprintf(conn, "POST / HTTP/1.1\r\nHost: edge.test\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n0\r\n", size, strings.Repeat("b", size))
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil || resp.StatusCode != http.StatusRequestTimeout {
		t.Errorf("%v %v", resp, err)
	}
	f.waitDone(t)
	f.wantRecord(t, 0, 408, "body-timeout")
	if n := f.connStat.GetMetrics().RequestBodyTimeoutsTotal; n != 1 {
		t.Errorf("%d timeouts counted", n)
	}
}

// The body on its way to the origin: a client that stalls gets a 408, not the 502 of
// a broken origin, and an origin that takes a body slowly is not the client's fault.
func TestSlowBodyToOrigin(t *testing.T) {
	const grace = 1500 * time.Millisecond // of real time: also a busy machine must keep to it
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			time.Sleep(2 * grace)
		}
		n, _ := io.Copy(io.Discard, r.Body)
		fmt.Fprint(w, n)
	}))
	t.Cleanup(origin.Close)
	u, _ := url.Parse(origin.URL)
	s, _ := serverWithEdge(t, &noModule{})
	s.originURL.Store(u)
	s.bodyLimits = bodyLimits{grace: grace, minRate: 500, pull: time.Minute}
	f := &streamFixture{handler: s.guardBodies(http.HandlerFunc(s.mainHandler))}
	for _, proto := range protos {
		t.Run(proto, func(t *testing.T) {
			t.Parallel()
			base, c := f.serve(t, proto)
			resp, err := c.Post(base+"/stall", "text/plain", slowBody(t, 1000, 0, 0, 0, false))
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusRequestTimeout {
				t.Errorf("stalled: status %d", resp.StatusCode)
			}
			const size = 32 << 20 // more than the buffers on the way hold
			resp, err = c.Post(base+"/slow", "text/plain", bytes.NewReader(make([]byte, size)))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if b, _ := io.ReadAll(resp.Body); resp.StatusCode != 200 || string(b) != fmt.Sprint(size) {
				t.Errorf("slow origin: status %d, %q", resp.StatusCode, b)
			}
		})
	}
}

// lateEdge is a module that asks for the request body in on_response only.
type lateEdge struct {
	fakeEdge
	req      atomic.Pointer[http.Request]
	answered atomic.Bool
}

func (*lateEdge) StartRequest(context.Context, *http.Request) (uint64, error) { return 1, nil }

func (e *lateEdge) ProcessRequest(_ context.Context, _ uint64, _ uint32, r *http.Request) error {
	e.req.Store(r)
	return nil
}

func (e *lateEdge) ProcessResponse(context.Context, uint64, *http.Response) error {
	e.answered.Store(true)
	_, err := io.Copy(io.Discard, e.req.Load().Body)
	return err
}

// The origin answers before the body is there, and then the module waits for it.
func TestSlowBodyAfterOriginAnswered(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		if err := rc.EnableFullDuplex(); err != nil { // or net/http waits for the body first
			t.Error(err)
		}
		io.WriteString(w, "from origin")
		rc.Flush()
		io.Copy(io.Discard, r.Body)
	}))
	t.Cleanup(origin.Close)
	u, _ := url.Parse(origin.URL)
	for _, proto := range protos {
		t.Run(proto, func(t *testing.T) {
			t.Parallel()
			e := &lateEdge{}
			s, _ := serverWithEdge(t, e)
			s.originURL.Store(u)
			s.bodyLimits = bodyLimits{grace: 3 * time.Second, minRate: 500, pull: time.Minute}
			f := &streamFixture{handler: s.guardBodies(http.HandlerFunc(s.mainHandler))}
			base, c := f.serve(t, proto)
			resp, err := c.Post(base+"/", "text/plain", slowBody(t, 1000, 0, 0, 0, false))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if b, _ := io.ReadAll(resp.Body); resp.StatusCode != http.StatusRequestTimeout || len(b) != 0 || !e.answered.Load() {
				t.Errorf("status %d, %q, origin answered: %v", resp.StatusCode, b, e.answered.Load())
			}
		})
	}
}

type noModule struct{ fakeEdge }

func (noModule) StartRequest(context.Context, *http.Request) (uint64, error) {
	return 0, edge.ErrNoEdgeFunction
}

// A handler that answers for long without reading a body that did arrive: no limit
// is left on the connection, neither for this answer nor for the next request.
func TestUnreadBodyLeavesNoDeadline(t *testing.T) {
	t.Parallel()
	const grace = time.Second
	s, _ := serverWithEdge(t, &noModule{})
	s.bodyLimits = bodyLimits{grace: grace, minRate: 500, pull: time.Minute}
	srv := httptest.NewServer(s.guardBodies(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for range 4 {
			io.WriteString(w, "x")
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
				return
			case <-time.After(grace / 2):
			}
		}
		io.WriteString(w, "end")
	})))
	defer srv.Close()
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	br := bufio.NewReader(conn)
	for range 2 {
		io.WriteString(conn, "POST / HTTP/1.1\r\nHost: edge.test\r\nContent-Length: 4\r\n\r\nbody")
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		if b, err := io.ReadAll(resp.Body); err != nil || string(b) != "xxxxend" {
			t.Fatalf("%q %v", b, err)
		}
		time.Sleep(grace + grace/4)
	}
}

// Over the limits a connection is closed at once, counted and recorded; one that
// ends makes room again. Both listeners count together.
func TestConnLimits(t *testing.T) {
	f := newStreamFixture(t, respondModule("ok"), streamLimits{})
	f.Server.connLimits = connLimits{maxOpen: 3, maxClient: 2}
	f.Server.connTimeouts = connTimeouts{header: time.Minute, idle: time.Minute}
	httpAddr, httpsAddr := f.startReal(t, true, time.Minute)
	wait := func(n int) {
		t.Helper()
		for end := time.Now().Add(20 * time.Second); f.openConns.count() != n; time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%d open, want %d", f.openConns.count(), n)
			}
		}
	}
	dial := func(from, to string) net.Conn {
		t.Helper()
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}}
		c, err := d.Dial("tcp", to)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	refused := func(c net.Conn, isTLS bool, reason string) {
		t.Helper()
		c.SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, err := c.Read(make([]byte, 1)); err == nil || strings.Contains(err.Error(), "timeout") {
			t.Fatalf("not closed: %v", err)
		}
		if r := f.connRecord(t, c.LocalAddr()); r.Conn.CloseReason != reason || r.Conn.TLS != isTLS || r.Conn.FirstBytes != nil {
			t.Errorf("recorded %q, TLS %v, %q", r.Conn.CloseReason, r.Conn.TLS, r.Conn.FirstBytes)
		}
	}
	f.record(t, 0) // startReal's own connection came and went
	wait(0)
	first := dial("127.0.0.1", httpAddr)
	dial("127.0.0.1", httpsAddr)
	wait(2)
	refused(dial("127.0.0.1", httpAddr), false, "refused:client")
	other := dial("127.0.0.2", httpsAddr)
	wait(3)
	refused(dial("127.0.0.2", httpsAddr), true, "refused:node")
	first.Close()
	other.Close()
	wait(1)
	c := dial("127.0.0.1", httpAddr)
	io.WriteString(c, "GET / HTTP/1.1\r\nHost: edge.test\r\n\r\n")
	if resp, err := http.ReadResponse(bufio.NewReader(c), nil); err != nil || resp.StatusCode != 200 {
		t.Errorf("after two ended: %v %v", resp, err)
	}
	if m := f.connStat.GetMetrics(); m.ConnsRefusedClientTotal != 1 || m.ConnsRefusedNodeTotal != 1 {
		t.Errorf("counted %d, %d refused", m.ConnsRefusedClientTotal, m.ConnsRefusedNodeTotal)
	}
}

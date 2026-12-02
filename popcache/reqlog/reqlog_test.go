package reqlog

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type memSink struct {
	mu   sync.Mutex
	recs []Record
}

func (s *memSink) Write(r Record) {
	s.mu.Lock()
	s.recs = append(s.recs, r)
	s.mu.Unlock()
}

func (s *memSink) all() []Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Record(nil), s.recs...)
}

// A request is recorded whole — source, method, path, query, headers, body (up to
// the cap, with the overflow flagged), status, handler — and the handler still
// receives the entire body.
func TestMiddlewareRecordsRequest(t *testing.T) {
	sink := &memSink{}
	var got []byte
	h := Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ = io.ReadAll(r.Body)
		SetHandler(r.Context(), "origin")
		w.WriteHeader(http.StatusTeapot)
		w.Write([]byte("short"))
	}), Options{Node: "s1", Sink: sink, MaxBody: 8})

	body := "0123456789abcdef"
	req := httptest.NewRequest("POST", "http://edge.example/wp-login.php?x=1&y=2", strings.NewReader(body))
	req.RemoteAddr = "203.0.113.9:51234"
	req.Header.Set("User-Agent", "scanner/1.0")
	req.Header.Add("X-Dup", "a")
	req.Header.Add("X-Dup", "b")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if string(got) != body {
		t.Fatalf("handler got %q, want the whole body", got)
	}
	rs := sink.all()
	if len(rs) != 1 {
		t.Fatalf("want 1 record, got %d", len(rs))
	}
	r := rs[0]
	if r.Node != "s1" || r.SrcIP != "203.0.113.9" || r.SrcPort != 51234 || r.Method != "POST" ||
		r.Path != "/wp-login.php" || r.Query != "x=1&y=2" || r.Host != "edge.example" {
		t.Errorf("request fields: %+v", r)
	}
	if string(r.Body) != body[:8] || !r.BodyTruncated {
		t.Errorf("body %q truncated=%v, want the first 8 bytes and truncated", r.Body, r.BodyTruncated)
	}
	if ua := r.Headers["User-Agent"]; len(ua) != 1 || ua[0] != "scanner/1.0" {
		t.Errorf("User-Agent %v", ua)
	}
	if d := r.Headers["X-Dup"]; len(d) != 2 || d[0] != "a" || d[1] != "b" {
		t.Errorf("repeated header %v", d)
	}
	if r.Status != http.StatusTeapot || r.RespBytes != 5 || r.Handler != "origin" {
		t.Errorf("response fields: status=%d bytes=%d handler=%q", r.Status, r.RespBytes, r.Handler)
	}
	if r.ID == "" || r.TS.IsZero() || r.Proto != "HTTP/1.1" {
		t.Errorf("id/ts/proto: %+v", r)
	}
}

// A handler that writes nothing still answers 200; a body under the cap is not
// flagged; geo is filled from the lookup.
func TestMiddlewareDefaults(t *testing.T) {
	sink := &memSink{}
	h := Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}),
		Options{Node: "s2", Sink: sink, MaxBody: 64, Geo: func(ip string) *Geo {
			if ip == "198.51.100.7" {
				return &Geo{ASN: 64500, Org: "Example", Country: "JP"}
			}
			return nil
		}})
	req := httptest.NewRequest("GET", "http://edge.example/", strings.NewReader("hi"))
	req.RemoteAddr = "198.51.100.7:1"
	h.ServeHTTP(httptest.NewRecorder(), req)
	r := sink.all()[0]
	if r.Status != http.StatusOK || r.BodyTruncated || string(r.Body) != "hi" {
		t.Errorf("%+v", r)
	}
	if r.Geo == nil || r.Geo.ASN != 64500 || r.Geo.Country != "JP" {
		t.Errorf("geo %+v", r.Geo)
	}
}

// The wrapped writer keeps Hijack (the edge function's abort) working, and an
// aborted request is still recorded.
func TestMiddlewareKeepsHijack(t *testing.T) {
	sink := &memSink{}
	srv := httptest.NewServer(Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Error("wrapped writer lost http.Hijacker")
			return
		}
		SetHandler(r.Context(), "abort")
		conn, _, err := hj.Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		conn.Close()
	}), Options{Node: "s1", Sink: sink, MaxBody: 64}))
	defer srv.Close()

	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(2 * time.Second)) // a regression must fail, not hang
	conn.Write([]byte("GET /x HTTP/1.1\r\nHost: a\r\n\r\n"))
	io.ReadAll(conn)
	conn.Close()

	deadline := time.Now().Add(2 * time.Second)
	for len(sink.all()) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	rs := sink.all()
	if len(rs) != 1 || rs[0].Handler != "abort" || rs[0].Path != "/x" {
		t.Fatalf("aborted request not recorded: %+v", rs)
	}
}

// The file sink writes one JSON object per line and rotates so the two files
// together stay within MaxBytes.
func TestFileSinkRotates(t *testing.T) {
	dir := t.TempDir()
	s, err := NewFileSink(dir, 2000)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 50; i++ {
		s.Write(Record{ID: "r", Path: strings.Repeat("p", 50)})
	}
	s.Close()
	cur, err := os.ReadFile(filepath.Join(dir, "requests.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	old, err := os.ReadFile(filepath.Join(dir, "requests.jsonl.1"))
	if err != nil {
		t.Fatalf("no rotated file: %v", err)
	}
	if len(cur)+len(old) > 2000 {
		t.Fatalf("%d bytes on disk, cap 2000", len(cur)+len(old))
	}
	sc := bufio.NewScanner(bytes.NewReader(cur))
	n := 0
	for sc.Scan() {
		var r Record
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatalf("line %d not JSON: %v", n, err)
		}
		n++
	}
	if n == 0 {
		t.Fatal("current file empty")
	}
}

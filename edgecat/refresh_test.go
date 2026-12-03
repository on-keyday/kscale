package edgecat

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/popcache/reqlog"
)

func insertRecords(t *testing.T, d testDSNs, recs []reqlog.Record) {
	t.Helper()
	ins, err := reqlog.NewPgInserter(context.Background(), d.writer)
	if err != nil {
		t.Fatal(err)
	}
	defer ins.Close()
	if err := ins.Insert(context.Background(), recs); err != nil {
		t.Fatal(err)
	}
}

func target(t *testing.T, s *Store, id string) (Target, bool) {
	t.Helper()
	ts, err := s.List(context.Background(), 100000)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range ts {
		if x.ID == id {
			return x, true
		}
	}
	return Target{}, false
}

func TestRefreshGroupsAndIsStable(t *testing.T) {
	d := dsns(t)
	ctx := context.Background()
	tag := uniq("grp")
	path := "/" + tag + "/.env"
	now := time.Now().UTC()
	insertRecords(t, d, []reqlog.Record{
		{ID: tag + "-1", TS: now, Node: "s1", SrcIP: "198.51.100.10", Method: "GET", Path: path},
		{ID: tag + "-2", TS: now.Add(time.Second), Node: "s2", SrcIP: "203.0.113.20", Method: "GET", Path: path, Query: "a=1"},
	})
	s := storeFor(t, d.catalog)
	if _, err := s.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	x, ok := target(t, s, httpTargetID("GET", path))
	if !ok || x.Kind != "http" || x.Hits != 2 || x.Sources != 2 || x.Protocol != "http" || len(x.SampleIDs) != 2 {
		t.Fatalf("target %+v found=%v", x, ok)
	}
}

func TestRefreshSkipsPrivate(t *testing.T) {
	d := dsns(t)
	tag := uniq("priv")
	insertRecords(t, d, []reqlog.Record{{ID: tag, TS: time.Now().UTC(), Node: "s1", SrcIP: "10.1.2.3", Method: "GET", Path: "/" + tag}})
	s := storeFor(t, d.catalog)
	if _, err := s.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if x, ok := target(t, s, httpTargetID("GET", "/"+tag)); ok {
		t.Fatalf("private source catalogued: %+v", x)
	}
}

func TestRefreshRaw(t *testing.T) {
	d := dsns(t)
	tag := uniq("raw")
	now := time.Now().UTC()
	rtsp := "OPTIONS /" + tag + " RTSP/1.0\r\n\r\n"
	ssh := "SSH-2.0-" + tag + "\r\n"
	bin := "\x00\x01" + tag + strings.Repeat("\xff", 40) // no newline: 16 bytes
	insertRecords(t, d, []reqlog.Record{
		{Kind: reqlog.KindConn, ID: tag + "-p", TS: now, Node: "s1", SrcIP: "198.51.100.11",
			Conn: &reqlog.ConnInfo{Transport: "tcp", FirstBytes: []byte(rtsp)}},
		{Kind: reqlog.KindConn, ID: tag + "-t", TS: now, Node: "s1", SrcIP: "198.51.100.11",
			Conn: &reqlog.ConnInfo{Transport: "tcp", TLS: true, HandshakeOK: true, Hello: &reqlog.ClientHello{Fingerprint: "f"},
				FirstBytes: []byte("\x16\x03\x01raw"), TLSFirstBytes: []byte(ssh)}},
		{Kind: reqlog.KindConn, ID: tag + "-b", TS: now, Node: "s2", SrcIP: "203.0.113.21",
			Conn: &reqlog.ConnInfo{Transport: "tcp", FirstBytes: []byte(bin)}},
		// A connection that got a request is not a raw target.
		{Kind: reqlog.KindConn, ID: tag + "-r", TS: now, Node: "s1", SrcIP: "198.51.100.11",
			Conn: &reqlog.ConnInfo{Transport: "tcp", Requests: 1, FirstBytes: []byte("GET /" + tag + "-served HTTP/1.1\r\n")}},
	})
	s := storeFor(t, d.catalog)
	if _, err := s.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ layer, sent, proto string }{
		{"plain", rtsp, "rtsp"},
		{"inside_tls", ssh, "ssh"},
		{"plain", bin, ""},
	} {
		head := Head([]byte(c.sent))
		x, ok := target(t, s, rawTargetID(c.layer, head))
		if !ok || x.Kind != "raw" || x.Layer != c.layer || string(x.Head) != string(head) || x.Protocol != c.proto || x.Hits != 1 {
			t.Errorf("%s %q: %+v found=%v", c.layer, head, x, ok)
		}
	}
	if x, ok := target(t, s, rawTargetID("plain", Head([]byte("GET /"+tag+"-served HTTP/1.1\r\n")))); ok {
		t.Errorf("served connection catalogued: %+v", x)
	}
}

func TestRefreshMatchesRefs(t *testing.T) {
	d := dsns(t)
	ctx := context.Background()
	tag := uniq("ref")
	w := storeFor(t, d.writer)
	if err := w.ReloadNuclei(ctx, []NucleiRef{
		{ID: "env-" + tag, Name: "Env", Severity: "high", Method: "GET", PathLike: "/" + tag + "/%/.env", Matchers: []byte(`[{"type":"word","words":["APP_KEY="]}]`)},
	}); err != nil {
		t.Fatal(err)
	}
	if err := w.ReloadRecog(ctx, []RecogRef{{File: "rtsp_servers.xml", Protocol: "rtsp", Description: "Cam " + tag, Pattern: "^Cam",
		Examples: []string{"Cam/1.0"}, Params: map[string]string{"service.vendor": "V"}}}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	insertRecords(t, d, []reqlog.Record{
		{ID: tag + "-e", TS: now, Node: "s1", SrcIP: "198.51.100.12", Method: "GET", Path: "/" + tag + "/app/.env"},
		{ID: tag + "-u", TS: now, Node: "s1", SrcIP: "198.51.100.12", Method: "GET", Path: "/" + tag + "-unknown"},
		{Kind: reqlog.KindConn, ID: tag + "-c", TS: now, Node: "s1", SrcIP: "198.51.100.12",
			Conn: &reqlog.ConnInfo{Transport: "tcp", FirstBytes: []byte("DESCRIBE /" + tag + " RTSP/1.0\r\n\r\n")}},
	})
	s := storeFor(t, d.catalog)
	st, err := s.Refresh(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !st.NucleiLoaded || !st.RecogLoaded {
		t.Fatalf("refs reported not loaded: %+v", st)
	}
	env, _ := target(t, s, httpTargetID("GET", "/"+tag+"/app/.env"))
	if env.RefSource != "nuclei" || len(env.RefIDs) != 1 || env.RefIDs[0] != "env-"+tag || !strings.Contains(string(env.Expected), "APP_KEY=") {
		t.Errorf("env target %+v expected=%s", env, env.Expected)
	}
	unk, _ := target(t, s, httpTargetID("GET", "/"+tag+"-unknown"))
	if unk.RefSource != "" || unk.ID == "" {
		t.Errorf("unknown target %+v", unk)
	}
	cam, _ := target(t, s, rawTargetID("plain", Head([]byte("DESCRIBE /"+tag+" RTSP/1.0\r\n"))))
	if cam.RefSource != "recog" || !strings.Contains(string(cam.Expected), "Cam "+tag) {
		t.Errorf("rtsp target %+v expected=%s", cam, cam.Expected)
	}
}

// Refreshes running at once (two nodewatch processes, or a test run beside a
// pass) take turns instead of deadlocking on each other's row locks.
func TestConcurrentRefresh(t *testing.T) {
	d := dsns(t)
	tag := uniq("conc")
	now := time.Now().UTC()
	var recs []reqlog.Record
	for i := 0; i < 40; i++ {
		recs = append(recs, reqlog.Record{ID: tag + "-" + string(rune('a'+i%26)) + string(rune('a'+i/26)), TS: now, Node: "s1",
			SrcIP: "198.51.100.16", Method: "GET", Path: "/" + tag + "/" + string(rune('a'+i%26)) + string(rune('a'+i/26))})
	}
	insertRecords(t, d, recs)
	errs := make(chan error, 6)
	for i := 0; i < 6; i++ {
		go func() {
			s, err := NewStore(context.Background(), d.catalog)
			if err != nil {
				errs <- err
				return
			}
			defer s.Close()
			_, err = s.Refresh(context.Background())
			errs <- err
		}()
	}
	for i := 0; i < 6; i++ {
		if err := <-errs; err != nil {
			t.Fatalf("concurrent refresh: %v", err)
		}
	}
}

// A binary probe carries random bytes early (a TLS ClientHello's random from byte
// 11): keyed by its first line or 16 bytes, every connection would be its own
// target. Known binary protocols are keyed by their fixed signature instead.
func TestRefreshBinaryProbesOneTarget(t *testing.T) {
	d := dsns(t)
	tag := uniq("bin")
	now := time.Now().UTC()
	// The "random" differs per run (from the tag), as it differs per connection.
	hello := func(random string) []byte {
		return []byte("\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03" + random + tag)
	}
	h1, h2 := hello("\xaa"+tag[len(tag)-4:]), hello("\x11"+tag[len(tag)-3:]+"\x0a") // the second with a newline
	insertRecords(t, d, []reqlog.Record{
		{Kind: reqlog.KindConn, ID: tag + "-1", TS: now, Node: "s1", SrcIP: "198.51.100.17",
			Conn: &reqlog.ConnInfo{Transport: "tcp", FirstBytes: h1}},
		{Kind: reqlog.KindConn, ID: tag + "-2", TS: now, Node: "s1", SrcIP: "198.51.100.18",
			Conn: &reqlog.ConnInfo{Transport: "tcp", FirstBytes: h2}},
	})
	s := storeFor(t, d.catalog)
	if _, err := s.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, h := range [][]byte{h1, h2} {
		if x, ok := target(t, s, rawTargetID("plain", Head(h))); ok {
			t.Fatalf("a hello got its own target: %+v", x)
		}
	}
	x, ok := target(t, s, rawTargetID("plain", []byte("\x16\x03\x01")))
	if !ok || x.Protocol != "tls" || x.Hits < 2 || x.Sources < 2 || x.LastSeen.Before(now.Add(-time.Second)) {
		t.Fatalf("TLS hellos on a plain port: %+v found=%v", x, ok)
	}
}

// More specific templates come first: a pattern with a leading variable must not
// crowd out the exact one.
func TestRefreshRanksSpecificTemplatesFirst(t *testing.T) {
	d := dsns(t)
	ctx := context.Background()
	tag := uniq("rank")
	w := storeFor(t, d.writer)
	// More loose matches than the 10 kept: the exact one must not be cut off.
	refs := []NucleiRef{{ID: "z-exact", Method: "GET", PathLike: "/" + tag + "-login.php"}}
	for i := 0; i < 11; i++ {
		refs = append(refs, NucleiRef{ID: fmt.Sprintf("a-loose-%02d", i), Method: "GET", PathLike: "/%" + tag + "-login.php"})
	}
	if err := w.ReloadNuclei(ctx, refs); err != nil {
		t.Fatal(err)
	}
	insertRecords(t, d, []reqlog.Record{{ID: tag, TS: time.Now().UTC(), Node: "s1", SrcIP: "198.51.100.19", Method: "GET", Path: "/" + tag + "-login.php"}})
	s := storeFor(t, d.catalog)
	if _, err := s.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	x, _ := target(t, s, httpTargetID("GET", "/"+tag+"-login.php"))
	if len(x.RefIDs) != 10 || x.RefIDs[0] != "z-exact" {
		t.Fatalf("ref ids %v", x.RefIDs)
	}
}

// With nuclei not loaded (a failed first download) but Recog loaded, http targets
// are not reported unknown, and their nuclei references are not cleared.
func TestRefreshPerTableRefs(t *testing.T) {
	d := dsns(t)
	ctx := context.Background()
	tag := uniq("pertable")
	w := storeFor(t, d.writer)
	if err := w.ReloadRecog(ctx, []RecogRef{{File: "ssh_banners.xml", Protocol: "ssh", Pattern: "^SSH"}}); err != nil {
		t.Fatal(err)
	}
	if err := w.ReloadNuclei(ctx, []NucleiRef{{ID: "kept-" + tag, Method: "GET", PathLike: "/" + tag + "-known"}}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	insertRecords(t, d, []reqlog.Record{
		{ID: tag + "-k", TS: now, Node: "s1", SrcIP: "198.51.100.20", Method: "GET", Path: "/" + tag + "-known"},
		{ID: tag + "-h", TS: now, Node: "s1", SrcIP: "198.51.100.20", Method: "GET", Path: "/" + tag + "-http"},
		{Kind: reqlog.KindConn, ID: tag + "-r", TS: now, Node: "s1", SrcIP: "198.51.100.20",
			Conn: &reqlog.ConnInfo{Transport: "tcp", FirstBytes: []byte("PING " + tag + "\r\n")}},
	})
	s := storeFor(t, d.catalog)
	if _, err := s.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if err := w.ReloadNuclei(ctx, nil); err != nil { // nuclei gone
		t.Fatal(err)
	}
	st, err := s.Refresh(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.NucleiLoaded || !st.RecogLoaded {
		t.Fatalf("stats %+v", st)
	}
	if known, _ := target(t, s, httpTargetID("GET", "/"+tag+"-known")); known.RefSource != "nuclei" {
		t.Fatalf("nuclei reference cleared while nuclei was not loaded: %+v", known)
	}
	unknown, _, err := s.TakeUnknown(ctx, st.UnknownKinds())
	if err != nil {
		t.Fatal(err)
	}
	var sawRaw bool
	for _, u := range unknown {
		if u.Kind == "http" {
			t.Fatalf("http target reported unknown without nuclei: %+v", u)
		}
		if strings.Contains(string(u.Head), tag) {
			sawRaw = true
		}
	}
	if !sawRaw {
		t.Fatal("raw unknown not reported")
	}
}

// Requests to popcache's own debug endpoints (handler "debug") are the operator's
// probes, not attacks: they never become targets.
func TestRefreshSkipsDebug(t *testing.T) {
	d := dsns(t)
	tag := uniq("dbg")
	insertRecords(t, d, []reqlog.Record{{ID: tag, TS: time.Now().UTC(), Node: "s1", SrcIP: "198.51.100.30", Method: "GET", Path: "/" + tag + "/statusz", Handler: "debug"}})
	s := storeFor(t, d.catalog)
	if _, err := s.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if x, ok := target(t, s, httpTargetID("GET", "/"+tag+"/statusz")); ok {
		t.Fatalf("debug request catalogued: %+v", x)
	}
}

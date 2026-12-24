package egresslog

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var (
	node   = netip.MustParseAddr("192.0.2.9")
	remote = netip.MustParseAddrPort("203.0.113.7:443")
	t0     = time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
)

func open(t *testing.T, dir string, opt Options) *Log {
	t.Helper()
	if opt.MaxBytes == 0 {
		opt.MaxBytes = 1 << 20
	}
	if opt.Keep == 0 {
		opt.Keep = 24 * time.Hour
	}
	l, warn, err := Open(dir, opt, t0)
	if err != nil || warn != nil {
		t.Fatal(err, warn)
	}
	return l
}

// session is container's, on the SNAT port, from t0+first to t0+last.
func session(container string, port uint16, first, last time.Duration) Session {
	return Session{Owner: Owner{Container: container, Sandbox: "s-" + container, PodIP: netip.MustParseAddr("10.200.0.2")},
		Proto: 6, PodPort: 40000, Addr: node, Port: port, Remote: remote,
		First: t0.Add(first), Last: t0.Add(last), Until: t0.Add(last + time.Second)}
}

func find(t *testing.T, l *Log, port uint16, at time.Duration) (string, []string) {
	t.Helper()
	r, err := l.Find(context.Background(), Query{Addr: netip.AddrPortFrom(node, port), From: t0.Add(at), To: t0.Add(at)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, s := range r.Sessions {
		names = append(names, s.Owner.Container)
	}
	return strings.Join(names, " "), r.Unknown
}

func expect(t *testing.T, l *Log, port uint16, at time.Duration, want string, unknown ...string) {
	t.Helper()
	got, u := find(t, l, port, at)
	ok := got == want && len(u) == len(unknown)
	for i := 0; ok && i < len(u); i++ {
		ok = strings.Contains(u[i], unknown[i])
	}
	if !ok {
		t.Errorf("port %d at +%v: %q, unknown %q; want %q, %q", port, at, got, u, want, unknown)
	}
}

func appendAt(t *testing.T, l *Log, at time.Duration, ss ...Session) {
	t.Helper()
	if err := l.Append(ss, t0.Add(at)); err != nil {
		t.Fatal(err)
	}
}

func TestFindByPortAndTime(t *testing.T) {
	dir := t.TempDir()
	l := open(t, dir, Options{})
	appendAt(t, l, time.Minute, session("a", 61000, 10*time.Second, 20*time.Second), session("b", 61000, 30*time.Second, 40*time.Second),
		session("b", 61001, 10*time.Second, 40*time.Second))
	for range 2 {
		expect(t, l, 61000, 15*time.Second, "a")
		expect(t, l, 61000, 25*time.Second, "")
		expect(t, l, 61000, 35*time.Second, "b")
		expect(t, l, 61002, 15*time.Second, "")
		expect(t, l, 61000, -time.Second, "", "the record begins at")
		l = open(t, dir, Options{}) // the next agent
	}
	q := Query{Addr: netip.AddrPortFrom(node, 61000), From: t0, To: t0.Add(time.Minute)}
	for r, want := range map[string]int{"203.0.113.7:0": 2, "203.0.113.7:443": 2, "203.0.113.7:80": 0, "198.51.100.1:0": 0} {
		q.Remote = netip.MustParseAddrPort(r)
		if got, err := l.Find(context.Background(), q, nil); err != nil || len(got.Sessions) != want {
			t.Errorf("remote %s: %d sessions, %v; want %d", r, len(got.Sessions), err, want)
		}
	}
	if r, _ := l.Find(context.Background(), Query{Addr: netip.MustParseAddrPort("192.0.2.10:61000"), From: t0, To: t0}, nil); r.KnownAddr {
		t.Error("knows an address the node never had")
	}
}

func TestUntilIsNotCutShort(t *testing.T) {
	l := open(t, t.TempDir(), Options{})
	s := session("a", 61000, 0, 0)
	s.Until = t0.Add(1500 * time.Microsecond)
	appendAt(t, l, time.Minute, s)
	expect(t, l, 61000, 1400*time.Microsecond, "a")
}

// The container with the most sessions pushes out its own only.
func TestMakeRoomTakesFromTheLargest(t *testing.T) {
	l := open(t, t.TempDir(), Options{MaxBytes: 40000, SegmentBytes: 4000})
	appendAt(t, l, time.Minute, session("quiet", 61000, time.Second, 2*time.Second))
	for i := range 1000 {
		at := time.Minute + time.Duration(i)*time.Second
		appendAt(t, l, at, session("noisy", 61001, at-time.Second, at-time.Second))
	}
	var size int64
	for _, s := range l.segs {
		size += s.disk()
	}
	if size > 40000 {
		t.Errorf("%d bytes kept, want at most 40000", size)
	}
	got, unknown := find(t, l, 61000, time.Second)
	if got != "quiet" {
		t.Errorf("the quiet container's session is gone (%q)", got)
	}
	if len(unknown) != 1 || !strings.HasPrefix(unknown[0], "noisy: sessions that ended before") {
		t.Errorf("unknown %q", unknown)
	}
	expect(t, l, 61001, time.Minute+999*time.Second, "noisy")
}

func TestKeep(t *testing.T) {
	l := open(t, t.TempDir(), Options{Keep: time.Hour})
	appendAt(t, l, time.Minute, session("a", 61000, 0, time.Second))
	if err := l.Expire(t0.Add(30 * time.Minute)); err != nil {
		t.Fatal(err)
	}
	expect(t, l, 61000, 0, "a")
	if err := l.Expire(t0.Add(2 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	expect(t, l, 61000, 0, "", "the record begins at 2026-01-02T03:01:00Z")
}

func TestLostTableIsAGap(t *testing.T) {
	dir := t.TempDir()
	l := open(t, dir, Options{})
	l.UseTable("boot1/7", true, t0)
	if err := l.Checkpoint(t0.Add(time.Hour), 3, t0.Add(40*time.Minute)); err != nil {
		t.Fatal(err)
	}
	l = open(t, dir, Options{})
	l.UseTable("boot1/7", true, t0.Add(61*time.Minute)) // taken over
	if l.Lost() != 0 {
		t.Errorf("Lost = %d with the same table", l.Lost())
	}
	l.UseTable("boot2/7", false, t0.Add(70*time.Minute))
	if l.Lost() != 3 {
		t.Errorf("Lost = %d, want 3", l.Lost())
	}
	expect(t, l, 61000, 30*time.Minute, "")
	expect(t, l, 61000, 50*time.Minute, "", "(3 known to be)")
	expect(t, l, 61000, 65*time.Minute, "", "(3 known to be)")
	expect(t, l, 61000, 71*time.Minute, "")
	// One that was recorded whole leaves none.
	l.EndTable("boot2/7", t0.Add(80*time.Minute))
	l.UseTable("boot2/9", false, t0.Add(90*time.Minute))
	expect(t, l, 61000, 85*time.Minute, "")
	// The same one, out of which another agent took sessions.
	l.UseTable("boot2/9", false, t0.Add(100*time.Minute))
	expect(t, l, 61000, 95*time.Minute, "", "an agent ran that did not record them")
}

// A container that seldom sends does not keep its old sessions by its new ones.
func TestKeepOfAQuietContainer(t *testing.T) {
	l := open(t, t.TempDir(), Options{Keep: 30 * time.Hour})
	for h := range 40 {
		at := time.Duration(h) * time.Hour
		if err := l.Expire(t0.Add(at)); err != nil {
			t.Fatal(err)
		}
		appendAt(t, l, at, session("a", 61000+uint16(h), at-time.Second, at-time.Second))
	}
	if got, _ := find(t, l, 61005, 5*time.Hour-time.Second); got != "" {
		t.Errorf("a session of 34 hours ago is kept: %q", got)
	}
	expect(t, l, 61020, 20*time.Hour-time.Second, "a")
}

func TestDamagedFiles(t *testing.T) {
	dir := t.TempDir()
	l := open(t, dir, Options{})
	appendAt(t, l, time.Minute, session("a", 61000, 0, time.Second))
	seg := filepath.Join(dir, l.segs[0].name)
	f, err := os.OpenFile(seg, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"proto":6,"po`); err != nil { // cut short
		t.Fatal(err)
	}
	f.Close()
	l = open(t, dir, Options{})
	expect(t, l, 61000, 0, "a", "a part of the record cannot be read")
	appendAt(t, l, 2*time.Minute, session("a", 61003, time.Second, 2*time.Second)) // not onto the half line
	expect(t, l, 61003, time.Second, "a", "a part of the record cannot be read")

	if err := os.WriteFile(filepath.Join(dir, stateFile), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	l, warn, err := Open(dir, Options{MaxBytes: 1 << 20, Keep: time.Hour}, t0.Add(3*time.Minute))
	if err != nil || warn == nil {
		t.Fatalf("warn %v, err %v; want a warning", warn, err)
	}
	expect(t, l, 61003, time.Second, "a", "a part of the record", "the record begins at 2026-01-02T03:03:00Z")
}

func TestGapsAreBounded(t *testing.T) {
	l := open(t, t.TempDir(), Options{})
	for i := range maxGaps + 5 {
		l.gapLocked(Gap{From: t0.Add(time.Duration(i) * time.Minute), To: t0.Add(time.Duration(i)*time.Minute + time.Second), Lost: 1, Cause: "x"})
	}
	if len(l.st.Gaps) != maxGaps || !l.st.Gaps[0].From.Equal(t0) || l.st.Gaps[0].Lost != 6 || l.Lost() != maxGaps+5 {
		t.Errorf("%d gaps, first %+v, Lost %d", len(l.st.Gaps), l.st.Gaps[0], l.Lost())
	}
}

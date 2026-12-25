package egresslog

import (
	"context"
	"log/slog"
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
	l, warn := openAt(t, dir, opt, t0)
	if warn != nil {
		t.Fatal(warn)
	}
	return l
}

// openAt is Open for a test, which does not end before the log's writer: the test's
// directory cannot be removed while that writes.
func openAt(t *testing.T, dir string, opt Options, now time.Time) (l *Log, warn error) {
	t.Helper()
	l, warn, err := Open(dir, opt, now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := l.Flush(ctx); ctx.Err() != nil {
			t.Error("the log's writer does not end:", err)
		}
	})
	return l, warn
}

// session is container's, on the SNAT port, from t0+first to t0+last.
func session(container string, port uint16, first, last time.Duration) Session {
	return Session{Owner: Owner{Container: container, Sandbox: "s-" + container, PodIP: netip.MustParseAddr("10.200.0.2")},
		Proto: 6, PodPort: 40000, Addr: node, Port: port, Remote: remote,
		First: t0.Add(first), Last: t0.Add(last), Until: t0.Add(last + time.Second)}
}

func find(t *testing.T, l *Log, port uint16, at time.Duration) (string, []string) {
	t.Helper()
	r, err := l.Find(context.Background(), Query{Addr: netip.AddrPortFrom(node, port), From: t0.Add(at), To: t0.Add(at)}, nil, false)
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
	l.Append(ss, t0.Add(at))
	flush(t, l)
}

func flush(t *testing.T, l *Log) {
	t.Helper()
	if err := l.Flush(context.Background()); err != nil {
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
		if got, err := l.Find(context.Background(), q, nil, false); err != nil || len(got.Sessions) != want {
			t.Errorf("remote %s: %d sessions, %v; want %d", r, len(got.Sessions), err, want)
		}
	}
	if r, _ := l.Find(context.Background(), Query{Addr: netip.MustParseAddrPort("192.0.2.10:61000"), From: t0, To: t0}, nil, false); r.KnownAddr {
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
	l.Expire(t0.Add(30 * time.Minute))
	flush(t, l)
	expect(t, l, 61000, 0, "a")
	l.Expire(t0.Add(2 * time.Hour))
	flush(t, l)
	expect(t, l, 61000, 0, "", "the record begins at 2026-01-02T03:01:00Z")
}

func TestLostTableIsAGap(t *testing.T) {
	dir := t.TempDir()
	l := open(t, dir, Options{})
	l.UseTable("boot1/7", true, false, t0)
	l.Checkpoint(t0.Add(time.Hour), 3, t0.Add(40*time.Minute))
	flush(t, l)
	l = open(t, dir, Options{})
	l.UseTable("boot1/7", true, false, t0.Add(61*time.Minute)) // taken over
	if l.Lost() != 0 {
		t.Errorf("Lost = %d with the same table", l.Lost())
	}
	l.UseTable("boot2/7", false, false, t0.Add(70*time.Minute))
	if l.Lost() != 3 {
		t.Errorf("Lost = %d, want 3", l.Lost())
	}
	expect(t, l, 61000, 30*time.Minute, "")
	expect(t, l, 61000, 50*time.Minute, "", "(3 known to be)")
	expect(t, l, 61000, 65*time.Minute, "", "(3 known to be)")
	expect(t, l, 61000, 71*time.Minute, "")
	// One that was recorded whole leaves none.
	l.EndTable("boot2/7", t0.Add(80*time.Minute))
	l.UseTable("boot2/9", false, false, t0.Add(90*time.Minute))
	expect(t, l, 61000, 85*time.Minute, "")
	// The same one, out of which another agent took sessions.
	l.UseTable("boot2/9", false, false, t0.Add(100*time.Minute))
	expect(t, l, 61000, 95*time.Minute, "", "an agent ran that did not record them")
}

// The table is another agent's, made after this log's was recorded whole.
func TestAdoptedTableIsAGap(t *testing.T) {
	l := open(t, t.TempDir(), Options{})
	l.UseTable("boot1/7", false, true, t0) // the first ever: Since says it
	if l.Lost() != 0 || len(l.st.Gaps) != 0 {
		t.Errorf("gaps %+v at the start of the record", l.st.Gaps)
	}
	a := Owner{Container: "a", PodIP: netip.MustParseAddr("10.200.0.2"), Ifindex: 3}
	l.SetOwners([]Owner{a})
	l.EndTable("boot1/7", t0.Add(10*time.Minute))
	l.UseTable("boot1/8", false, true, t0.Add(20*time.Minute))
	expect(t, l, 61000, 5*time.Minute, "")
	expect(t, l, 61000, 15*time.Minute, "", "an agent ran that did not record them")
	if o, _ := l.Owner(a.PodIP); !o.Unsure {
		t.Error("the owner counts as sure")
	}
	l.SetOwners([]Owner{a})
	if o, _ := l.Owner(a.PodIP); o.Unsure {
		t.Error("the owner is unsure after it was set")
	}
}

// The clock was ahead when the record began.
func TestSinceIsNotInTheFuture(t *testing.T) {
	dir := t.TempDir()
	open(t, dir, Options{})
	l, _ := openAt(t, dir, Options{MaxBytes: 1 << 20, Keep: time.Hour}, t0.Add(-time.Hour))
	expect(t, l, 61000, -30*time.Minute, "")
}

// A container that seldom sends does not keep its old sessions by its new ones.
func TestKeepOfAQuietContainer(t *testing.T) {
	l := open(t, t.TempDir(), Options{Keep: 30 * time.Hour})
	for h := range 40 {
		at := time.Duration(h) * time.Hour
		l.Expire(t0.Add(at))
		appendAt(t, l, at, session("a", 61000+uint16(h), at-time.Second, at-time.Second))
	}
	if got, _ := find(t, l, 61005, 5*time.Hour-time.Second); got != "" {
		t.Errorf("a session of 34 hours ago is kept: %q", got)
	}
	expect(t, l, 61020, 20*time.Hour-time.Second, "a")
}

// blockState makes the state file unwritable, as a full disk does, until the
// returned function puts back what was there.
func blockState(t *testing.T, dir string) (restore func()) {
	t.Helper()
	path := filepath.Join(dir, stateFile)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	return func() {
		t.Helper()
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// Room is made also while the state cannot be saved, and the next process knows
// what went.
func TestMakeRoomWithoutState(t *testing.T) {
	dir := t.TempDir()
	opt := Options{MaxBytes: 20000, SegmentBytes: 4000}
	l := open(t, dir, opt)
	restore := blockState(t, dir)
	for i := range 300 {
		at := time.Minute + time.Duration(i)*time.Second
		l.Append([]Session{session("a", 61000, at-time.Second, at-time.Second)}, t0.Add(at))
		_ = l.Flush(context.Background())
	}
	var size int64
	for _, s := range l.segs {
		size += s.disk()
	}
	if size > 20000 || len(l.stubs) == 0 {
		t.Fatalf("%d bytes kept, want at most 20000; %d stubs", size, len(l.stubs))
	}
	expect(t, l, 61000, time.Minute, "", "a: sessions that ended before")
	stubs := l.stubs
	for _, name := range stubs {
		if fi, err := os.Stat(filepath.Join(dir, name)); err != nil || fi.Size() > 200 {
			t.Errorf("%s: %v, %v; want its header alone", name, fi, err)
		}
	}
	restore()
	l = open(t, dir, opt)
	expect(t, l, 61000, time.Minute, "", "a: sessions that ended before")
	expect(t, l, 61000, time.Minute+299*time.Second, "a")
	for _, name := range stubs {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Errorf("%s is left although the state is saved: %v", name, err)
		}
	}
}

// A segment that is cut while Find reads it is not taken for a whole one.
func TestSegmentCutMeanwhile(t *testing.T) {
	l := open(t, t.TempDir(), Options{})
	appendAt(t, l, time.Minute, session("a", 61000, 0, time.Second))
	s := *l.segs[0]
	if err := l.cut(l.segs[0]); err != nil {
		t.Fatal(err)
	}
	if err := l.scan(&s, func(header) bool { return true }, func(line) {}); err == nil {
		t.Error("no error")
	}
}

// What Expire removed is not "nobody" for the next process, saved or not.
func TestExpireWithoutState(t *testing.T) {
	dir := t.TempDir()
	l := open(t, dir, Options{Keep: time.Hour})
	appendAt(t, l, time.Minute, session("a", 61000, 0, time.Second))
	restore := blockState(t, dir)
	l.Expire(t0.Add(2 * time.Hour))
	if err := l.Flush(context.Background()); err == nil {
		t.Error("no error although the state cannot be saved")
	}
	if len(l.segs) != 0 {
		t.Error("the segment is kept")
	}
	restore()
	l, _ = openAt(t, dir, Options{MaxBytes: 1 << 20, Keep: time.Hour}, t0.Add(2*time.Hour))
	expect(t, l, 61000, 0, "", "the record begins at")
}

func TestBehindUntilSaved(t *testing.T) {
	dir := t.TempDir()
	l := open(t, dir, Options{})
	restore := blockState(t, dir)
	l.gapLocked(Gap{From: t0, To: t0.Add(time.Second), Lost: 1, Cause: "x"})
	l.Checkpoint(t0, 0, t0)
	if err := l.Flush(context.Background()); err == nil || !l.Behind() {
		t.Errorf("%v, Behind %v", err, l.Behind())
	}
	restore()
	l.Checkpoint(t0, 0, t0)
	if err := l.Flush(context.Background()); err != nil || l.Behind() {
		t.Errorf("%v, Behind %v", err, l.Behind())
	}
	l = open(t, dir, Options{})
	expect(t, l, 61000, 0, "", "(1 known to be)")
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
	l, warn := openAt(t, dir, Options{MaxBytes: 1 << 20, Keep: time.Hour}, t0.Add(3*time.Minute))
	if warn == nil {
		t.Fatal("no warning")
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

// stopDisk makes l's writer stop, as at a disk that no longer answers, until the returned
// function is called: it waits in the logger. l has to be opened with stall as its
// logger's writer.
func stopDisk(t *testing.T, l *Log, dir string, st *stall) (resume func()) {
	t.Helper()
	restore := blockState(t, dir)
	l.Checkpoint(t0, 0, t0) // fails, and says so
	<-st.reached
	restore()
	return func() { close(st.resume) }
}

type stall struct{ reached, resume chan struct{} }

func (s *stall) Write(b []byte) (int, error) {
	select {
	case s.reached <- struct{}{}:
	default:
	}
	<-s.resume
	return len(b), nil
}

func newStall() (*stall, *slog.Logger) {
	s := &stall{reached: make(chan struct{}, 1), resume: make(chan struct{})}
	return s, slog.New(slog.NewTextHandler(s, nil))
}

// While the disk stands still nothing waits for it, and what is not written is known,
// both here and to a process that finds only the files.
func TestDiskStandsStill(t *testing.T) {
	dir := t.TempDir()
	st, logger := newStall()
	l := open(t, dir, Options{Logger: logger})
	l.UseTable("boot1/7", true, false, t0)
	l.Checkpoint(t0.Add(time.Minute), 1, t0.Add(10*time.Second))
	flush(t, l)
	resume := stopDisk(t, l, dir, st)

	l.Append([]Session{session("a", 61000, 10*time.Second, 70*time.Second)}, t0.Add(80*time.Second))
	l.SetOwners([]Owner{{Container: "b", PodIP: netip.MustParseAddr("10.200.0.3")}})
	l.Checkpoint(t0.Add(80*time.Second), 0, t0.Add(80*time.Second))
	l.Expire(t0.Add(80 * time.Second))
	if !l.Behind() {
		t.Error("not behind")
	}
	expect(t, l, 61000, 65*time.Second, "a")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if err := l.Flush(ctx); err == nil {
		t.Error("Flush did not wait")
	}

	// The process dies here, and the node with it.
	died := t.TempDir()
	if err := os.CopyFS(died, os.DirFS(dir)); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(died, stateFile), 0o600); err != nil {
		t.Fatal(err)
	}
	next := open(t, died, Options{})
	next.UseTable("boot2/3", false, false, t0.Add(2*time.Minute))
	expect(t, next, 61000, 65*time.Second, "", "(1 known to be)")
	flush(t, next)

	resume()
	flush(t, l)
	if l.Behind() {
		t.Error("behind after all is written")
	}
	for range 2 {
		expect(t, l, 61000, 65*time.Second, "a")
		if o, _ := l.Owner(netip.MustParseAddr("10.200.0.3")); o.Container != "b" {
			t.Errorf("owner %+v", o)
		}
		l = open(t, dir, Options{})
	}
}

// The state that is saved while sessions wait still has them as open.
func TestStateDoesNotOvertakeSessions(t *testing.T) {
	dir := t.TempDir()
	l := open(t, dir, Options{})
	l.UseTable("boot1/7", true, false, t0)
	l.Checkpoint(t0.Add(time.Minute), 1, t0.Add(10*time.Second))
	flush(t, l)
	l.pending = []Session{session("a", 61000, 10*time.Second, 70*time.Second)}
	l.st.table = table{Table: "boot1/7", Checkpoint: t0.Add(80 * time.Second)}
	if err := l.save(); err != nil {
		t.Fatal(err)
	}
	next := open(t, dir, Options{})
	next.UseTable("boot2/3", false, false, t0.Add(2*time.Minute))
	expect(t, next, 61000, 30*time.Second, "", "(1 known to be)")
	flush(t, next)
}

// Sessions beyond what may wait are counted as missing.
func TestPendingIsBounded(t *testing.T) {
	dir := t.TempDir()
	st, logger := newStall()
	l := open(t, dir, Options{Logger: logger, MaxBytes: 1 << 30})
	resume := stopDisk(t, l, dir, st)
	ss := make([]Session, maxPending-1)
	for i := range ss {
		ss[i] = session("a", 61001, 0, time.Second)
	}
	l.Append(ss, t0.Add(time.Minute))
	l.Append([]Session{session("a", 61000, 0, time.Second), session("a", 61000, 0, time.Second), session("a", 61000, 0, 2*time.Second)}, t0.Add(time.Minute))
	if len(l.pending) != maxPending || l.Lost() != 2 {
		t.Errorf("%d wait, Lost = %d; want %d and 2", len(l.pending), l.Lost(), maxPending)
	}
	expect(t, l, 61000, 0, "a", "(2 known to be)")
	resume()
	flush(t, l)
	expect(t, l, 61000, 0, "a", "(2 known to be)")
}

// The caller has no table although the log knows of one: its sessions may be lost.
func TestFindWithoutTable(t *testing.T) {
	l := open(t, t.TempDir(), Options{})
	q := Query{Addr: netip.AddrPortFrom(node, 61000), From: t0.Add(time.Minute), To: t0.Add(time.Minute)}
	for _, c := range []struct {
		do   func()
		want int
	}{
		{func() {}, 0},
		{func() {
			l.UseTable("boot1/7", true, false, t0)
			l.Checkpoint(t0.Add(2*time.Minute), 3, t0.Add(30*time.Second))
		}, 1},
		{func() { l.EndTable("boot1/7", t0.Add(3*time.Minute)) }, 0},
	} {
		c.do()
		r, err := l.Find(context.Background(), q, nil, true)
		if err != nil || len(r.Unknown) != c.want || c.want == 1 && !strings.Contains(r.Unknown[0], "(3 known to be)") {
			t.Errorf("unknown %q, %v; want %d", r.Unknown, err, c.want)
		}
	}
	if l.Lost() != 0 {
		t.Errorf("Lost = %d: asking is no loss", l.Lost())
	}
	flush(t, l)
}

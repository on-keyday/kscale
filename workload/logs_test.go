package workload

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
)

// logEngine is an engine that keeps logs under a temp root, rotating at 100
// bytes and keeping 3 files, on a clock the test advances.
func logEngine(t *testing.T, f *fakeRuntime) (e *Engine, root string, tick func()) {
	t.Helper()
	root = filepath.Join(t.TempDir(), "logs")
	e = NewEngine(f, nil, WithLogs(root, 100, 3))
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	e.now = func() time.Time { return now }
	return e, root, func() { now = now.Add(time.Second) }
}

func writeLog(t *testing.T, path, content string) {
	t.Helper()
	lf, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		t.Fatal(err)
	}
	defer lf.Close()
	if _, err := lf.WriteString(content); err != nil {
		t.Fatal(err)
	}
}

func line(text string) string {
	return "2026-01-02T03:04:05.000000000Z stdout F " + text + "\n"
}

func TestLogLocationReachesRuntime(t *testing.T) {
	f := newFake()
	e, root, _ := logEngine(t, f)
	if err := applySettled(context.Background(), e, []Spec{nginx()}); err != nil {
		t.Fatal(err)
	}
	c := f.byName("web")
	dir := filepath.Join(root, "web")
	if got := f.logDirs[c.PodSandboxId]; got != dir {
		t.Fatalf("sandbox LogDirectory = %q, want %q", got, dir)
	}
	if got := f.logPaths[c.Id]; got != "0.log" {
		t.Fatalf("container LogPath = %q, want 0.log", got)
	}
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		t.Fatalf("log directory: %v, %v", fi, err)
	}
}

// Without WithLogs nothing is named: the runtime discards the output as it
// did before logs existed.
func TestNoLogRootNamesNoLog(t *testing.T) {
	f := newFake()
	e := NewEngine(f, nil)
	if err := applySettled(context.Background(), e, []Spec{nginx()}); err != nil {
		t.Fatal(err)
	}
	c := f.byName("web")
	if f.logDirs[c.PodSandboxId] != "" || f.logPaths[c.Id] != "" {
		t.Fatalf("log location set without a log root: %q %q", f.logDirs[c.PodSandboxId], f.logPaths[c.Id])
	}
	if _, _, err := e.TailLog("web", 100); !errors.Is(err, ErrNoLog) {
		t.Fatalf("TailLog without a log root: %v", err)
	}
}

// Turning logs on is not a spec change: a container an agent without logs
// created keeps running (and keeps its hash) under one that keeps them.
func TestLogsDoNotRecreate(t *testing.T) {
	f := newFake()
	ctx := context.Background()
	if err := applySettled(ctx, NewEngine(f, nil), []Spec{nginx()}); err != nil {
		t.Fatal(err)
	}
	old := f.byName("web")
	e, _, _ := logEngine(t, f)
	if err := applySettled(ctx, e, []Spec{nginx()}); err != nil {
		t.Fatal(err)
	}
	if c := f.byName("web"); c.Id != old.Id || f.creates != 1 {
		t.Fatalf("container recreated when logs were turned on (creates=%d)", f.creates)
	}
	if len(f.reopens) != 0 {
		t.Fatalf("reopened a container that has no log file: %v", f.reopens)
	}
}

// A container name that is not a flat token never becomes a path.
func TestLogDirOfUnsafeName(t *testing.T) {
	for _, name := range []string{"..", "a/b", "../../etc", "", "A", "a..b", strings.Repeat("a", 64)} {
		d := logDirName(name)
		if !strings.HasPrefix(d, "_") || len(d) != 33 || strings.ContainsAny(d, "/.") {
			t.Errorf("logDirName(%q) = %q", name, d)
		}
	}
	if d := logDirName("web-1.x_y"); d != "web-1.x_y" {
		t.Errorf("flat name changed: %q", d)
	}
}

func TestLogRotation(t *testing.T) {
	f := newFake()
	e, root, tick := logEngine(t, f)
	ctx := context.Background()
	if err := applySettled(ctx, e, []Spec{nginx()}); err != nil {
		t.Fatal(err)
	}
	c := f.byName("web")
	dir := filepath.Join(root, "web")
	live := filepath.Join(dir, "0.log")

	// Below the limit: left alone.
	writeLog(t, live, line("small"))
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if len(f.reopens) != 0 {
		t.Fatalf("rotated a file below the limit")
	}

	// Four rotations: the file is renamed, the runtime reopens, and only the 2
	// newest rotated files stay beside the live one (3 files in all).
	var gens []string
	for i := 0; i < 4; i++ {
		tick()
		gen := line(strings.Repeat(string(rune('a'+i)), 100))
		gens = append(gens, gen)
		writeLog(t, live, gen)
		if err := e.Converge(ctx); err != nil {
			t.Fatal(err)
		}
		if len(f.reopens) != i+1 || f.reopens[i] != c.Id {
			t.Fatalf("round %d: reopens = %v, want one more for %s", i, f.reopens, c.Id)
		}
		if fi, err := os.Stat(live); err != nil || fi.Size() != 0 {
			t.Fatalf("round %d: live file after rotation: %v %v", i, fi, err)
		}
	}
	old, err := rotatedLogs(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(old) != 2 {
		t.Fatalf("rotated files kept: %v, want 2", old)
	}
	for i, name := range old {
		got, _ := os.ReadFile(filepath.Join(dir, name))
		if string(got) != gens[2+i] {
			t.Fatalf("%s holds %q, want generation %d", name, got, 2+i)
		}
	}
	if f.creates != 1 {
		t.Fatalf("rotation recreated the container")
	}
}

// The runtime could not reopen: the file goes back under its name (the
// container still writes to it) and the next converge tries again. The
// converge itself does not fail: the desired set is applied.
func TestLogRotationReopenFails(t *testing.T) {
	f := newFake()
	e, root, _ := logEngine(t, f)
	ctx := context.Background()
	if err := applySettled(ctx, e, []Spec{nginx()}); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "web")
	live := filepath.Join(dir, "0.log")
	big := line(strings.Repeat("x", 100))
	writeLog(t, live, big)
	f.reopenErr = errors.New("runtime busy")
	if err := e.Converge(ctx); err != nil {
		t.Fatalf("a failed rotation failed the converge: %v", err)
	}
	if len(f.reopens) != 1 {
		t.Fatalf("reopens = %v, want 1", f.reopens)
	}
	if got, _ := os.ReadFile(live); string(got) != big {
		t.Fatalf("live file after a failed reopen: %q", got)
	}
	if old, _ := rotatedLogs(dir); len(old) != 0 {
		t.Fatalf("rotated file left after a failed reopen: %v", old)
	}
	f.reopenErr = nil
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if old, _ := rotatedLogs(dir); len(old) != 1 {
		t.Fatalf("not rotated on the retry: %v", old)
	}
}

// An exited container holds no file open: the rename is the whole rotation.
func TestLogRotationOfExitedContainer(t *testing.T) {
	f := newFake()
	e, root, _ := logEngine(t, f)
	ctx := context.Background()
	spec := nginx()
	spec.Restart = "never"
	if err := applySettled(ctx, e, []Spec{spec}); err != nil {
		t.Fatal(err)
	}
	f.byName("web").State = criapi.ContainerState_CONTAINER_EXITED
	dir := filepath.Join(root, "web")
	writeLog(t, filepath.Join(dir, "0.log"), line(strings.Repeat("x", 100)))
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if len(f.reopens) != 0 {
		t.Fatalf("asked the runtime to reopen an exited container's log")
	}
	if old, _ := rotatedLogs(dir); len(old) != 1 {
		t.Fatalf("rotated files: %v, want 1", old)
	}
}

// A recreated container (spec change) keeps the log directory; a container
// taken out of the desired set loses it.
func TestLogsFollowTheDeclaration(t *testing.T) {
	f := newFake()
	e, root, _ := logEngine(t, f)
	ctx := context.Background()
	if err := applySettled(ctx, e, []Spec{nginx()}); err != nil {
		t.Fatal(err)
	}
	live := filepath.Join(root, "web", "0.log")
	writeLog(t, live, line("first run"))
	changed := nginx()
	changed.Image = "nginx:2"
	if err := applySettled(ctx, e, []Spec{changed}); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(live); string(got) != line("first run") {
		t.Fatalf("log lost on a recreate: %q", got)
	}
	if c := f.byName("web"); f.logDirs[c.PodSandboxId] != filepath.Join(root, "web") {
		t.Fatalf("recreated container got another log directory")
	}
	if err := applySettled(ctx, e, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(root, "web")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("log directory of a removed container still there: %v", err)
	}
}

func TestTailLog(t *testing.T) {
	f := newFake()
	e, root, _ := logEngine(t, f)
	if _, _, err := e.TailLog("web", 100); !errors.Is(err, ErrNoLog) {
		t.Fatalf("no directory: %v", err)
	}
	dir := filepath.Join(root, "web")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.TailLog("web", 100); !errors.Is(err, ErrNoLog) {
		t.Fatalf("empty directory: %v", err)
	}
	writeLog(t, filepath.Join(dir, "0.log.20260102T030405.000000000Z"), line("one")+line("two"))
	writeLog(t, filepath.Join(dir, "0.log.20260102T030406.000000000Z"), line("three"))
	writeLog(t, filepath.Join(dir, "0.log"), line("four")+line("five"))
	all := line("one") + line("two") + line("three") + line("four") + line("five")

	got, more, err := e.TailLog("web", 1<<20)
	if err != nil || more || string(got) != all {
		t.Fatalf("whole log: %q more=%v err=%v", got, more, err)
	}
	// Exactly the live file: complete lines, and older output is reported.
	got, more, err = e.TailLog("web", len(line("four")+line("five")))
	if err != nil || !more || string(got) != line("four")+line("five") {
		t.Fatalf("live file only: %q more=%v err=%v", got, more, err)
	}
	// A cut inside a line drops the rest of that line; it crosses into the
	// rotated files when the live one is shorter.
	got, more, err = e.TailLog("web", len(line("three")+line("four")+line("five"))+3)
	if err != nil || !more || string(got) != line("three")+line("four")+line("five") {
		t.Fatalf("across files: %q more=%v err=%v", got, more, err)
	}
	// A cut exactly at a line's start keeps that line.
	got, more, err = e.TailLog("web", len(line("five")))
	if err != nil || !more || string(got) != line("five") {
		t.Fatalf("cut at a line boundary: %q more=%v err=%v", got, more, err)
	}
	got, more, err = e.TailLog("web", len(line("two")+line("three")+line("four")+line("five")))
	if err != nil || !more || string(got) != line("two")+line("three")+line("four")+line("five") {
		t.Fatalf("cut at a line boundary of a rotated file: %q more=%v err=%v", got, more, err)
	}
	got, more, err = e.TailLog("web", 5)
	if err != nil || !more || len(got) != 0 {
		t.Fatalf("shorter than a line: %q more=%v err=%v", got, more, err)
	}
	// A symlink in place of the log is not followed.
	secret := filepath.Join(t.TempDir(), "secret")
	writeLog(t, secret, "secret\n")
	if err := os.Remove(filepath.Join(dir, "0.log")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(dir, "0.log")); err != nil {
		t.Fatal(err)
	}
	if got, _, err := e.TailLog("web", 1<<20); err == nil {
		t.Fatalf("read through a symlink: %q", got)
	}
}

// A converge removes the logs left by a container that is no longer declared
// (a removal an earlier agent run did not finish), and nothing that is not a
// log file.
func TestLogSweep(t *testing.T) {
	f := newFake()
	e, root, _ := logEngine(t, f)
	ctx := context.Background()
	stale := filepath.Join(root, "old")
	other := filepath.Join(root, "shared")
	for _, d := range []string{stale, other} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		writeLog(t, filepath.Join(d, "0.log"), line("x"))
		writeLog(t, filepath.Join(d, "0.log.20260102T030405.000000000Z"), line("y"))
	}
	writeLog(t, filepath.Join(other, "notes.txt"), "not a log\n")
	writeLog(t, filepath.Join(root, "file"), "not a directory\n")
	if err := applySettled(ctx, e, []Spec{nginx()}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(stale); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale log directory not removed: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(other, "notes.txt")); err != nil || string(got) != "not a log\n" {
		t.Fatalf("a file that is not a log was touched: %q %v", got, err)
	}
	if _, err := os.Lstat(filepath.Join(root, "file")); err != nil {
		t.Fatalf("a file in the log root was removed: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(root, "web")); err != nil {
		t.Fatalf("the desired container's log directory: %v", err)
	}
}

// A container whose removal failed may still write: its logs stay until a
// converge removes it.
func TestLogsStayWhileRemovalFails(t *testing.T) {
	f := newFake()
	e, root, _ := logEngine(t, f)
	ctx := context.Background()
	if err := applySettled(ctx, e, []Spec{nginx()}); err != nil {
		t.Fatal(err)
	}
	f.stopErr = errors.New("runtime busy")
	if err := applySettled(ctx, e, nil); err == nil {
		t.Fatal("removal did not fail")
	}
	if _, err := os.Lstat(filepath.Join(root, "web")); err != nil {
		t.Fatalf("logs removed although the container is still there: %v", err)
	}
	f.stopErr = nil
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(root, "web")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("logs left after the removal went through: %v", err)
	}
}

// A log directory someone else prepared (a symlink, or one others can write
// to) is refused, and the container is not created over it.
func TestLogDirNotOurs(t *testing.T) {
	for _, tc := range []struct {
		name string
		prep func(t *testing.T, dir string)
	}{
		{"symlink", func(t *testing.T, dir string) {
			if err := os.Symlink(t.TempDir(), dir); err != nil {
				t.Fatal(err)
			}
		}},
		{"writable by others", func(t *testing.T, dir string) {
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dir, 0o777); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake()
			e, root, _ := logEngine(t, f)
			if err := os.MkdirAll(root, 0o700); err != nil {
				t.Fatal(err)
			}
			tc.prep(t, filepath.Join(root, "web"))
			err := applySettled(context.Background(), e, []Spec{nginx()})
			if err == nil || !strings.Contains(err.Error(), "log directory") {
				t.Fatalf("err = %v, want a log directory refusal", err)
			}
			if f.creates != 0 {
				t.Fatalf("container created over a log directory that is not the agent's")
			}
		})
	}
}

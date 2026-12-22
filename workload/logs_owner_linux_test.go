package workload

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The runtime runs as root and creates a missing log file root:root 0640; the
// agent runs as a user of its own. These tests hold the engine to reading the
// logs all the same. Each scenario runs twice: with the fake runtime's stand-in
// for such a file (mode 0, any user), and with two real users
// (TestLogsWithRuntimeAsRoot).

type ownerEnv struct {
	f    *fakeRuntime
	e    *Engine
	dir  string // of the container "web"
	now  time.Time
	ctx  context.Context
	spec Spec
}

func newOwnerEnv(t *testing.T, f *fakeRuntime, root string) *ownerEnv {
	env := &ownerEnv{f: f, dir: filepath.Join(root, "web"), ctx: context.Background(),
		now: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), spec: nginx()}
	env.spec.Restart = "always"
	env.e = NewEngine(f, nil, WithLogs(root, 100, 5))
	env.e.now = func() time.Time { return env.now }
	t.Cleanup(func() {
		for id := range f.logFiles {
			f.closeLog(id)
		}
	})
	if err := applySettled(env.ctx, env.e, []Spec{env.spec}); err != nil {
		t.Fatal(err)
	}
	return env
}

// print is output of the running container.
func (env *ownerEnv) print(t *testing.T, s string) {
	t.Helper()
	lf := env.f.logFiles[env.f.byName("web").Id]
	if lf == nil {
		t.Fatal("the runtime holds no log file open")
	}
	if _, err := lf.WriteString(s); err != nil {
		t.Fatal(err)
	}
}

func (env *ownerEnv) converge(t *testing.T) {
	t.Helper()
	env.now = env.now.Add(time.Hour)
	if err := env.e.Converge(env.ctx); err != nil {
		t.Fatal(err)
	}
}

func (env *ownerEnv) wantLog(t *testing.T, want string, wantMore bool) {
	t.Helper()
	got, more, err := env.e.TailLog("web", MaxLogTail)
	if err != nil {
		t.Fatalf("the agent cannot read the log: %v", err)
	}
	if string(got) != want || more != wantMore {
		t.Fatalf("log = %q more=%v, want %q more=%v", got, more, want, wantMore)
	}
}

// runtimeOwnsLog puts the container in the state an agent that left the
// creation of the file to the runtime leaves behind.
func (env *ownerEnv) runtimeOwnsLog(t *testing.T) {
	t.Helper()
	if err := os.Remove(filepath.Join(env.dir, logFile)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	if err := env.f.openLog(env.f.byName("web").Id); err != nil {
		t.Fatal(err)
	}
	if _, _, err := env.e.TailLog("web", MaxLogTail); !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("the runtime's file is readable by the agent (err = %v): this test shows nothing", err)
	}
}

var ownerScenarios = []struct {
	name string
	run  func(t *testing.T, env *ownerEnv)
}{
	{"running, restarted, rotated", func(t *testing.T, env *ownerEnv) {
		first, second := line("first run"), line("second run")
		env.print(t, first)
		env.wantLog(t, first, false)

		old := env.f.crash("web", 1, "Error", env.now, env.now)
		env.converge(t)
		if c := env.f.byName("web"); c == nil || c.Id == old.Id {
			t.Fatal("not restarted")
		}
		env.print(t, second)
		env.wantLog(t, first+second, false)

		big := line(strings.Repeat("x", 100))
		env.print(t, big)
		env.converge(t)
		if len(env.f.reopens) != 1 {
			t.Fatalf("reopens = %v, want 1", env.f.reopens)
		}
		after := line("after the rotation")
		env.print(t, after)
		env.wantLog(t, first+second+big+after, false)
	}},
	{"rotated while exited, then restarted", func(t *testing.T, env *ownerEnv) {
		big := line(strings.Repeat("x", 100))
		env.print(t, big)
		// Still in its crash-loop backoff at the converge that rotates.
		at := env.now.Add(time.Hour)
		env.f.crash("web", 1, "Error", at, at)
		env.converge(t)
		if old, _ := rotatedLogs(env.dir); len(old) != 1 || len(env.f.reopens) != 0 {
			t.Fatalf("rotated files %v, reopens %v; want one and none", old, env.f.reopens)
		}
		env.converge(t)
		env.print(t, line("next run"))
		env.wantLog(t, big+line("next run"), false)
	}},
	{"file of an earlier agent, container running", func(t *testing.T, env *ownerEnv) {
		env.runtimeOwnsLog(t)
		env.print(t, line("lost to the agent"))
		env.converge(t)
		// Nothing readable yet: an error, not an empty log.
		if _, _, err := env.e.TailLog("web", MaxLogTail); !errors.Is(err, fs.ErrPermission) {
			t.Fatalf("err = %v, want a permission error", err)
		}
		env.print(t, line("new"))
		env.wantLog(t, line("new"), true)
		env.converge(t)
		if len(env.f.reopens) != 1 || env.f.creates != 1 {
			t.Fatalf("reopens %v, creates %d; want the file replaced once and the container kept", env.f.reopens, env.f.creates)
		}
	}},
	{"file of an earlier agent, container recreated", func(t *testing.T, env *ownerEnv) {
		env.runtimeOwnsLog(t)
		env.print(t, line("lost to the agent"))
		env.f.crash("web", 1, "Error", env.now, env.now)
		env.converge(t)
		env.print(t, line("new"))
		env.wantLog(t, line("new"), true)
	}},
	{"file of an earlier agent, old container cannot be stopped", func(t *testing.T, env *ownerEnv) {
		env.runtimeOwnsLog(t)
		env.f.stopErr = errors.New("runtime busy")
		changed := env.spec
		changed.Env = []string{"A=1"}
		if err := env.e.Apply(env.ctx, []Spec{changed}); err == nil {
			t.Fatal("the stop did not fail")
		}
		// It goes on running, in a file the agent reads and rotates.
		env.print(t, line("still running"))
		env.wantLog(t, line("still running"), true)
	}},
	{"removed", func(t *testing.T, env *ownerEnv) {
		env.runtimeOwnsLog(t)
		if err := applySettled(env.ctx, env.e, nil); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Lstat(env.dir); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("log directory of a removed container still there: %v", err)
		}
	}},
}

func TestLogsRuntimeFileUnreadable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads any file; TestLogsWithRuntimeAsRoot covers this")
	}
	for _, sc := range ownerScenarios {
		t.Run(sc.name, func(t *testing.T) {
			sc.run(t, newOwnerEnv(t, newFake(), filepath.Join(t.TempDir(), "logs")))
		})
	}
}

// TestLogsWithRuntimeAsRoot runs the scenarios with the fake runtime as root
// and the engine as another user without capabilities, in one process: the
// thread's effective ids change around each file the runtime opens. As a
// normal user it runs itself again in a user namespace, where it is root; it
// is skipped where that cannot be made (unshare(1), a subuid range).
func TestLogsWithRuntimeAsRoot(t *testing.T) {
	const inner = "KSCALE_TEST_LOGS_INNER"
	if os.Geteuid() != 0 {
		if os.Getenv(inner) != "" {
			t.Fatal("not root inside the user namespace")
		}
		ns := []string{"--map-root-user", "--map-auto"}
		if out, err := exec.Command("unshare", append(ns, "true")...).CombinedOutput(); err != nil {
			t.Skipf("needs root or a user namespace with a uid range: %v %s", err, out)
		}
		cmd := exec.Command("unshare", append(ns, os.Args[0], "-test.run=^TestLogsWithRuntimeAsRoot$", "-test.v")...)
		cmd.Env = append(os.Environ(), inner+"=1")
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "--- PASS: TestLogsWithRuntimeAsRoot") {
			t.Fatalf("in the user namespace: %v\n%s", err, out)
		}
		return
	}
	for _, sc := range ownerScenarios {
		t.Run(sc.name, func(t *testing.T) {
			// Never unlocked: the thread, its groups dropped, ends with the goroutine.
			runtime.LockOSThread()
			base, err := os.MkdirTemp("/tmp", "kscale-logs-") // not TMPDIR: the agent's user must be able to reach it
			if err != nil {
				t.Fatal(err)
			}
			const agent = 65534
			if err := os.Chown(base, agent, agent); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				setThreadUser(t, 0)
				os.RemoveAll(base)
			})
			f := newFake()
			f.asRuntime = func(fn func()) {
				setThreadUser(t, 0)
				defer setThreadUser(t, agent)
				fn()
			}
			setThreadUser(t, agent)
			sc.run(t, newOwnerEnv(t, f, filepath.Join(base, "logs")))
		})
	}
}

// setThreadUser sets the effective uid and gid of this thread alone (the
// syscall package's functions change every thread) and drops its groups. The
// kernel clears the effective capabilities on leaving uid 0 and gives them
// back on returning to it.
func setThreadUser(t *testing.T, id uintptr) {
	t.Helper()
	const keep = ^uintptr(0)
	call := func(name string, nr, a, b, c uintptr) {
		if _, _, errno := syscall.RawSyscall(nr, a, b, c); errno != 0 {
			t.Fatalf("%s: %v", name, errno)
		}
	}
	call("setresuid", syscall.SYS_SETRESUID, keep, 0, keep) // the rest needs root
	call("setgroups", syscall.SYS_SETGROUPS, 0, 0, 0)
	call("setresgid", syscall.SYS_SETRESGID, keep, id, keep)
	call("setresuid", syscall.SYS_SETRESUID, keep, id, keep)
}

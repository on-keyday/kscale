package workload

import (
	"context"
	"errors"
	"slices"
	"testing"
)

func orderEngine(t *testing.T) (*fakeRuntime, *Engine) {
	t.Helper()
	f := newFake()
	for _, img := range []string{"a:1", "b:1", "c:1"} {
		f.images[img] = true // present: Apply creates at once, no background pull
	}
	e := NewEngine(f, nil)
	t.Cleanup(e.Close)
	return f, e
}

func setOf(name string) []Spec {
	return []Spec{{Name: name, Image: name + ":1", Restart: "always"}}
}

// desiredNames is the engine's desired set, sorted.
func desiredNames(e *Engine) []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []string
	for name := range e.desired {
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

func runningNames(f *fakeRuntime) []string {
	var out []string
	for _, c := range f.ctrs {
		out = append(out, c.Metadata.Name)
	}
	slices.Sort(out)
	return out
}

// An older push whose handler waits for the engine's lock (held here, as a
// converge holds it while it talks to the runtime) while a newer push takes the
// lock first must not put its older set back when it gets the lock: the agent
// would run the older set, and the periodic converge keep it, until the next
// change or reconnect. Across connections (the older handler is from a
// connection that dropped; the newer push came on the reconnect) and within one.
func TestOlderPushWaitingForTheLockKeepsTheNewerSet(t *testing.T) {
	for _, tc := range []struct {
		name         string
		older, newer PushOrder
	}{
		{"reconnect", PushOrder{Conn: 1, Gen: 200}, PushOrder{Conn: 2, Gen: 300}},
		{"reconnect, control plane without generations", PushOrder{Conn: 1}, PushOrder{Conn: 2}},
		{"one connection", PushOrder{Conn: 1, Gen: 200}, PushOrder{Conn: 1, Gen: 300}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, e := orderEngine(t)
			ctx := context.Background()
			if err := e.ApplyAt(ctx, PushOrder{Conn: 1, Gen: 100}, setOf("c")); err != nil {
				t.Fatal(err)
			}

			e.mu.Lock() // a converge holds the lock
			done := make(chan error, 1)
			go func() { done <- e.ApplyAt(ctx, tc.older, setOf("a")) }()
			err := e.applyAtLocked(ctx, tc.newer, setOf("b")) // the newer push gets the lock first
			e.mu.Unlock()
			if err != nil {
				t.Fatalf("newer push: %v", err)
			}
			olderErr := <-done // the older push takes the lock after it

			if !errors.Is(olderErr, ErrStalePush) {
				t.Errorf("older push returned %v, want ErrStalePush", olderErr)
			}
			if err := e.Converge(ctx); err != nil {
				t.Fatal(err)
			}
			if got := desiredNames(e); !slices.Equal(got, []string{"b"}) {
				t.Fatalf("desired = %v after the older push, want the newer set [b]", got)
			}
			if got := runningNames(f); !slices.Equal(got, []string{"b"}) {
				t.Fatalf("runtime runs %v, want [b]", got)
			}
		})
	}
}

// A control plane that predates the generation sends 0 on every push: on one
// connection its pushes apply in the order they take the lock, as before.
func TestPushWithoutGenerationAppliesAsBefore(t *testing.T) {
	f, e := orderEngine(t)
	ctx := context.Background()
	for _, name := range []string{"a", "b", "c", "a"} {
		if err := e.ApplyAt(ctx, PushOrder{Conn: 1}, setOf(name)); err != nil {
			t.Fatalf("push %s: %v", name, err)
		}
		if got := runningNames(f); !slices.Equal(got, []string{name}) {
			t.Fatalf("after push %s the runtime runs %v", name, got)
		}
	}
	// A generation after none (a control plane whose stores had none yet).
	if err := e.ApplyAt(ctx, PushOrder{Conn: 1, Gen: 5}, setOf("b")); err != nil {
		t.Fatal(err)
	}
	// Apply (no order) is never refused.
	if err := e.Apply(ctx, setOf("c")); err != nil {
		t.Fatal(err)
	}
	if got := runningNames(f); !slices.Equal(got, []string{"c"}) {
		t.Fatalf("runtime runs %v, want [c]", got)
	}
}

// Generations are compared within one connection only. A control plane that
// restarted with its clock stepped back sends lower generations, on a new
// connection: they are applied. A push on an older connection is stale whatever
// its generation. The same generation again is a re-push of the same state.
func TestGenerationComparedWithinAConnection(t *testing.T) {
	f, e := orderEngine(t)
	ctx := context.Background()
	steps := []struct {
		order PushOrder
		set   string
		stale bool
	}{
		{PushOrder{Conn: 1, Gen: 500}, "a", false},
		{PushOrder{Conn: 1, Gen: 500}, "a", false}, // re-push
		{PushOrder{Conn: 1, Gen: 400}, "c", true},
		{PushOrder{Conn: 2, Gen: 100}, "b", false}, // the restarted control plane
		{PushOrder{Conn: 1, Gen: 600}, "c", true},  // the old connection's handler, late
		{PushOrder{Conn: 2, Gen: 50}, "c", true},
		{PushOrder{Conn: 2, Gen: 0}, "c", true}, // read before the control plane's stores had a generation
		{PushOrder{Conn: 2, Gen: 100}, "b", false},
		{PushOrder{Conn: 3, Gen: 0}, "c", false}, // reconnected to a control plane that predates the field
		{PushOrder{Conn: 3, Gen: 0}, "b", false},
	}
	want := ""
	for i, s := range steps {
		err := e.ApplyAt(ctx, s.order, setOf(s.set))
		if s.stale != errors.Is(err, ErrStalePush) || (!s.stale && err != nil) {
			t.Fatalf("step %d %+v: err = %v, want stale %v", i, s.order, err, s.stale)
		}
		if !s.stale {
			want = s.set
		}
		if got := runningNames(f); !slices.Equal(got, []string{want}) {
			t.Fatalf("step %d %+v: runtime runs %v, want [%s]", i, s.order, got, want)
		}
	}
}

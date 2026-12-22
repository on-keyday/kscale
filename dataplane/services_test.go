package dataplane

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	pb "github.com/on-keyday/kscale/protobuf/proto"
)

type svcConf struct {
	Name string `json:"name,omitempty"`
}

// svcProcess is one agent process whose own services set a conf and a list.
type svcProcess struct {
	cp    *checkpoint
	rec   *ServiceRecord
	conf  *Section[svcConf]
	items *Section[[]string]
	got   []string // what the replay applied
	fail  error
}

func (f *cpFixture) svc(hooks Hooks) *svcProcess {
	p := &svcProcess{}
	p.rec = NewServiceRecord(func(_ context.Context, ac *AppliedConfig) error {
		c, _, err := p.conf.Applied(ac)
		if err != nil {
			return err
		}
		items, _, err := p.items.Applied(ac)
		if err != nil {
			return err
		}
		if p.fail != nil {
			return p.fail
		}
		p.got = append([]string{c.Name}, items...)
		return nil
	})
	p.conf = NewSection[svcConf](p.rec, "conf")
	p.items = NewSection[[]string](p.rec, "items")
	p.cp = newCheckpoint(f.path, hooks.DpType(), p.rec, f.clock.now, slog.New(slog.DiscardHandler))
	p.rec.cp = p.cp
	return p
}

func (p *svcProcess) setConf(name string, err error) error {
	return p.conf.Record(func() error { return err }, func(c *svcConf) { c.Name = name })
}

func (p *svcProcess) add(item string, err error) error {
	return p.items.Record(func() error { return err }, func(l *[]string) { *l = append(*l, item) })
}

func (p *svcProcess) restore(hooks Hooks) error {
	ac, err := p.cp.restorableLocked(week)
	if err != nil {
		return err
	}
	return restoreOrder(bg, hooks, "", nil, p.rec, ac)
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestServiceSectionsReplayBeforeStart(t *testing.T) {
	f := newCPFixture(t)
	h := &restoreHooks{}
	p := f.svc(h)
	p.cp.markConnected()
	must(t, p.setConf("a", nil))
	must(t, p.add("x", nil))
	must(t, p.add("y", nil))
	s := &dpService{hooks: h, cp: p.cp, runCtx: bg, logger: slog.New(slog.DiscardHandler)}
	if _, err := s.StartDataplane(bg, nil); err != nil {
		t.Fatal(err)
	}

	h2 := &restoreHooks{}
	p2 := f.svc(h2)
	p2.fail = errors.New("no")
	if err := p2.restore(h2); err == nil || len(h2.calls) != 0 {
		t.Fatalf("a failed replay: %v, calls %q; want an error and no Start", err, h2.calls)
	}
	p2.fail = nil
	must(t, p2.restore(h2))
	if want := []string{"a", "x", "y"}; !reflect.DeepEqual(p2.got, want) {
		t.Fatalf("replayed %q, want %q", p2.got, want)
	}
	if want := []string{"Start"}; !reflect.DeepEqual(h2.calls, want) {
		t.Fatalf("calls %q, want %q", h2.calls, want)
	}
}

// A settled connection replaces what it did not push again, except in a section
// where a push was refused.
func TestServiceSectionsSettle(t *testing.T) {
	f := newCPFixture(t)
	p := f.svc(nopHooks{})
	p.cp.settle(p.cp.markConnected())
	must(t, p.setConf("old", nil))
	must(t, p.add("x", nil))

	p = f.svc(nopHooks{})
	gen := p.cp.markConnected()
	if err := p.add("bad", errors.New("refused")); err == nil {
		t.Fatal("the refusal was not returned")
	}
	must(t, p.add("y", nil))
	// Not settled yet: the record is still complete.
	if ac := f.svc(nopHooks{}).cp.cur; len(ac.Services) != 2 {
		t.Fatalf("sections before settle: %s", ac.Services)
	}
	p.cp.settle(gen)
	next := f.svc(nopHooks{})
	must(t, next.restore(nopHooks{}))
	// "x" was only on disk: withdrawn while the agent was down, it must not stay
	// because of the refused push.
	if want := []string{"", "y"}; !reflect.DeepEqual(next.got, want) {
		t.Fatalf("after settle %q, want %q", next.got, want)
	}
	// What this process applied stays when a later connection has a refused push.
	gen = p.cp.markConnected()
	if err := p.add("bad", errors.New("refused")); err == nil {
		t.Fatal("the refusal was not returned")
	}
	p.cp.settle(gen)
	next = f.svc(nopHooks{})
	must(t, next.restore(nopHooks{}))
	if want := []string{"", "y"}; !reflect.DeepEqual(next.got, want) {
		t.Fatalf("after a refused push %q, want %q", next.got, want)
	}

	p = f.svc(nopHooks{})
	gen = p.cp.markConnected()
	must(t, p.setConf("new", nil))
	p.cp.settle(gen)
	next = f.svc(nopHooks{})
	must(t, next.restore(nopHooks{}))
	if want := []string{"new"}; !reflect.DeepEqual(next.got, want) {
		t.Fatalf("after a clean settle %q, want %q", next.got, want)
	}
	must(t, p.setConf("", nil)) // empty: dropped, and with it the file
	if _, err := os.Stat(f.path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("an empty record is still on disk: %v", err)
	}
}

func TestUnusableSectionIsRefused(t *testing.T) {
	for name, services := range map[string]string{
		"unknown section": `{"other":{"name":"a"}}`,
		"unknown field":   `{"conf":{"name":"a","deny":true}}`,
		"wrong type":      `{"conf":["a"]}`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newCPFixture(t)
			data := `{"version":1,"dp_type":"test","saved_at":"2026-01-02T03:04:05Z","run":"running","services":` + services + `}`
			must(t, os.WriteFile(f.path, []byte(data), 0o600))
			if !json.Valid([]byte(data)) {
				t.Fatal("test data")
			}
			h := &restoreHooks{}
			p := f.svc(h)
			if err := p.restore(h); err == nil || len(h.calls) != 0 {
				t.Fatalf("restore = %v, calls %q", err, h.calls)
			}
		})
	}
}

type activeSecretHooks struct{ *restoreHooks }

func (activeSecretHooks) RestoreOmits() RestoreOmits { return RestoreOmits{InactiveSecrets: true} }

func TestInactiveSecretsStayOffTheDisk(t *testing.T) {
	f := newCPFixture(t)
	_, s := f.process(activeSecretHooks{&restoreHooks{}})
	for _, r := range []*pb.DataplaneServiceSyncSecretRequest{
		{SharedSecret: []byte("k1"), ConfigId: 1},
		{SharedSecret: []byte("k2"), ConfigId: 2, AcceptOnly: true},
		{SharedSecret: []byte("k3"), ConfigId: 3},
	} {
		if _, err := s.SyncSecret(bg, r); err != nil {
			t.Fatal(err)
		}
	}
	if ac := f.read(t); len(ac.Secrets) != 1 || ac.Secrets[0].ConfigID != 3 || ac.Secrets[0].AcceptOnly {
		t.Fatalf("secrets on disk: %+v", ac.Secrets)
	}
}

// Without Restorable Hooks, or with the restore off, a section only calls.
func TestSectionWithoutCheckpoint(t *testing.T) {
	dir := t.TempDir()
	rec := NewServiceRecord(func(context.Context, *AppliedConfig) error { return nil })
	sec := NewSection[svcConf](rec, "conf")
	NewDetached(t.Context(), Config{DataDir: dir, App: "test", Hooks: &restoreHooks{}, Services: rec, Restore: RestoreConfig{MaxAge: time.Hour}}, slog.New(slog.DiscardHandler))
	called := false
	must(t, sec.Record(func() error { called = true; return nil }, func(c *svcConf) { c.Name = "a" }))
	if !called {
		t.Fatal("not called")
	}
	if m, _ := filepath.Glob(filepath.Join(dir, "applied*")); len(m) != 0 {
		t.Fatalf("wrote %s", strings.Join(m, ", "))
	}
}

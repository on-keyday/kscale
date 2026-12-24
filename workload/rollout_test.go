package workload

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
)

// rolloutTest drives an engine whose clock the test moves.
type rolloutTest struct {
	t     *testing.T
	f     *fakeRuntime
	e     *Engine
	clock time.Time  // read directly only by the test's goroutine
	mu    sync.Mutex // a pull's goroutine reads the clock too
}

func newRolloutTest(t *testing.T, opts ...Option) *rolloutTest {
	rt := &rolloutTest{t: t, f: newFake(), clock: time.Unix(1_000_000, 0)}
	rt.restartAgent(opts...)
	return rt
}

// restartAgent replaces the engine; the runtime keeps what it has.
func (rt *rolloutTest) restartAgent(opts ...Option) {
	rt.e = NewEngine(rt.f, nil, opts...)
	rt.t.Cleanup(rt.e.Close)
	rt.e.now = func() time.Time {
		rt.mu.Lock()
		defer rt.mu.Unlock()
		return rt.clock
	}
}

func (rt *rolloutTest) advance(d time.Duration) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	rt.clock = rt.clock.Add(d)
}

func (rt *rolloutTest) apply(s Spec) {
	rt.t.Helper()
	if err := applySettled(context.Background(), rt.e, []Spec{s}); err != nil {
		rt.t.Fatal(err)
	}
}

func (rt *rolloutTest) after(d time.Duration) {
	rt.t.Helper()
	rt.advance(d)
	if err := rt.e.Converge(context.Background()); err != nil {
		rt.t.Fatal(err)
	}
}

// crashFor converges every second for d; every run of image exits at once.
func (rt *rolloutTest) crashFor(image string, d time.Duration) {
	rt.t.Helper()
	for range int(d / time.Second) {
		if c := rt.f.byName("web"); c != nil && c.Image.Image == image && c.State == criapi.ContainerState_CONTAINER_RUNNING {
			rt.f.crash("web", 3, "Error", rt.clock, rt.clock)
		}
		rt.after(time.Second)
	}
}

func (rt *rolloutTest) wantRuns(image string) *criapi.Container {
	rt.t.Helper()
	c := rt.f.byName("web")
	if c == nil || c.Image.Image != image || c.State != criapi.ContainerState_CONTAINER_RUNNING {
		rt.t.Fatalf("container = %+v, want %s running", c, image)
	}
	return c
}

func (rt *rolloutTest) wantUpdate(state, reason string) {
	rt.t.Helper()
	if u := statusOf(rt.t, rt.e, "web").Update; u.State != state || !strings.Contains(u.Reason, reason) {
		rt.t.Fatalf("update = %+v, want %q with reason %q", u, state, reason)
	}
}

func version(image string, revision uint64) Spec {
	return Spec{Name: "web", Image: image, Restart: "always", UpdateDeadline: 60, Revision: revision}
}

// failed is a test whose web:1 was healthy and whose web:2 failed its deadline.
func failed(t *testing.T, opts ...Option) *rolloutTest {
	t.Helper()
	rt := newRolloutTest(t, opts...)
	rt.apply(version("web:1", 1))
	rt.after(healthyAfter)
	rt.apply(version("web:2", 2))
	rt.crashFor("web:2", 60*time.Second)
	return rt
}

func TestUpdateRollsBackAtItsDeadline(t *testing.T) {
	rt := newRolloutTest(t)
	rt.apply(version("web:1", 1))
	rt.after(healthyAfter)
	rt.wantUpdate("", "")

	rt.apply(version("web:2", 2))
	rt.crashFor("web:2", 59*time.Second)
	rt.wantUpdate(UpdatePending, "")
	if c := rt.f.byName("web"); c.Image.Image != "web:2" {
		t.Fatalf("rolled back before the deadline: %+v", c)
	}
	rt.crashFor("web:2", time.Second)
	c := rt.wantRuns("web:1")
	rt.wantUpdate(UpdateRolledBack, "last exit 3 Error")

	// The same declaration pushed again (a reconnect) is the same attempt.
	rt.apply(version("web:2", 2))
	rt.after(time.Hour)
	if got := rt.wantRuns("web:1"); got.Id != c.Id {
		t.Fatal("a repeated push recreated the container")
	}
	// Applied again, it is a new one.
	rt.apply(version("web:2", 3))
	rt.wantRuns("web:2")
	rt.wantUpdate(UpdatePending, "")
	rt.after(healthyAfter)
	rt.wantUpdate("", "")
	// Healthy once: a crash loop later is the restart policy's.
	rt.crashFor("web:2", 5*time.Minute)
	if c := rt.f.byName("web"); c.Image.Image != "web:2" {
		t.Fatalf("a healthy update was rolled back: %+v", c)
	}
}

// With update_deadline taken off, the failed declaration runs whatever happens.
func TestUpdateWithoutDeadlineIsNotRolledBack(t *testing.T) {
	rt := failed(t)
	s := version("web:2", 3)
	s.UpdateDeadline = 0
	rt.apply(s)
	rt.crashFor("web:2", 10*time.Minute)
	if c := rt.f.byName("web"); c.Image.Image != "web:2" {
		t.Fatalf("runs %+v", c)
	}
	rt.wantUpdate("", "")
}

func TestFirstDeclarationIsNotRolledBack(t *testing.T) {
	rt := newRolloutTest(t)
	rt.apply(version("web:1", 1))
	rt.crashFor("web:1", 2*time.Minute)
	if c := rt.f.byName("web"); c.Image.Image != "web:1" {
		t.Fatalf("runs %+v", c)
	}
	rt.wantUpdate(UpdateFailed, "no earlier declaration was healthy")
	// It recovers by itself.
	rt.after(restartBackoffMax)
	rt.wantRuns("web:1")
	rt.after(healthyAfter)
	rt.wantUpdate("", "")
}

// A declaration that was never healthy is not gone back to: the one before is.
func TestRollbackSkipsAnUnhealthyDeclaration(t *testing.T) {
	rt := newRolloutTest(t)
	rt.apply(version("web:1", 1))
	rt.after(healthyAfter)
	rt.apply(version("web:2", 2))
	rt.crashFor("web:2", 20*time.Second)
	rt.apply(version("web:3", 3))
	rt.crashFor("web:3", 59*time.Second)
	if c := rt.f.byName("web"); c.Image.Image != "web:3" {
		t.Fatalf("web:3 did not get a deadline of its own: %+v", c)
	}
	rt.crashFor("web:3", time.Second)
	rt.wantRuns("web:1")
}

// A newer declaration wins over a rollback, also one that waits for its image.
func TestNewDeclarationWinsOverRollback(t *testing.T) {
	rt := failed(t)
	rt.apply(version("web:3", 3))
	rt.wantRuns("web:3")
	rt.after(healthyAfter)
	rt.wantUpdate("", "")

	delete(rt.f.images, "web:3")
	rt.f.pullGate = make(chan struct{})
	rt.apply2(version("web:4", 4)) // its pull hangs: web:3 keeps running
	rt.after(time.Hour)
	rt.wantRuns("web:3")
	rt.wantUpdate(UpdatePending, "not begun: pulling web:4") // the deadline does not count
	close(rt.f.pullGate)
	rt.e.pullWG.Wait()
	rt.after(0)
	rt.wantRuns("web:4")
	rt.wantUpdate(UpdatePending, "")
	rt.crashFor("web:4", 60*time.Second)
	rt.apply2(version("web:5", 5)) // web:3's image is gone, so its pull is under way
	rt.e.pullWG.Wait()
	rt.after(0)
	rt.wantRuns("web:5")
}

// apply2 is apply without waiting for pulls.
func (rt *rolloutTest) apply2(s Spec) {
	rt.t.Helper()
	if err := rt.e.Apply(context.Background(), []Spec{s}); err != nil {
		rt.t.Fatal(err)
	}
}

// Fields outside the hash and the current secret values are the current
// declaration's; a network change is not rolled back.
func TestRollbackSpecKeepsCurrentRestrictions(t *testing.T) {
	good := Spec{Name: "web", Image: "web:1", Restart: "always", Network: NetworkPod, Ports: []string{"tcp:80"},
		Egress: []string{"tcp:203.0.113.0/24"}, MemoryLimitBytes: 64 << 20, SecretEnv: []string{"A=a", "B=b"},
		Secrets: map[string]Secret{"a": {Value: "a1", Tag: "1"}, "b": {Value: "b1", Tag: "1"}}}
	desired := Spec{Name: "web", Image: "web:2", Restart: "always", Network: NetworkPod, StopTimeout: 7,
		MemoryLimitBytes: 32 << 20, CPULimitMillicores: 100, LocalPorts: []string{"tcp:81:81"}, PeerPorts: []string{"tcp:82:db"},
		SecretEnv: []string{"A=a"}, Secrets: map[string]Secret{"a": {Value: "a2", Tag: "2"}}, UpdateDeadline: 60, Revision: 9}
	got, err := rollbackSpec(&good, desired)
	if err != nil {
		t.Fatal(err)
	}
	want := desired
	want.Image, want.Ports, want.SecretEnv = good.Image, good.Ports, good.SecretEnv
	want.Secrets = map[string]Secret{"a": {Value: "a2", Tag: "2"}, "b": {Value: "b1", Tag: "1"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("rollback spec\n%+v, want\n%+v", got, want)
	}
	if good.Secrets["a"].Value != "a1" {
		t.Fatal("the kept declaration was changed")
	}

	rotated := good
	rotated.Secrets = map[string]Secret{"a": {Value: "a2", Tag: "2"}, "b": {Value: "b1", Tag: "1"}}
	host := Spec{Name: "web", Image: "web:2", Restart: "always"}
	conflict := desired
	conflict.LocalPorts = []string{"tcp:81:80"} // web:1 has tcp:80 on the VIP
	for want, s := range map[string]Spec{"secret values": rotated, "network mode": host, "does not fit": conflict} {
		if _, err := rollbackSpec(&good, s); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error %v, want %q", err, want)
		}
	}
}

// unhashedValues has two valid values for each field outside the spec hash that is
// always the current declaration's. TestRollbackSpecTakesEveryUnhashedField fails on
// a field that is missing here.
func unhashedValues() map[string][2]any {
	return map[string][2]any{
		"StopTimeout":        {uint32(7), uint32(8)},
		"LocalPorts":         {[]string{"tcp:81:81"}, []string{"tcp:82:82"}},
		"Egress":             {[]string{"tcp:203.0.113.0/24"}, []string{"udp:198.51.100.0/24"}},
		"PeerPorts":          {[]string{"tcp:83:db"}, []string{"tcp:84:db"}},
		"CPULimitMillicores": {uint32(100), uint32(200)},
		"MemoryLimitBytes":   {uint64(32 << 20), uint64(64 << 20)},
		"UpdateDeadline":     {uint32(60), uint32(90)},
		"Revision":           {uint64(1), uint64(2)},
		"EgressMaxAge":       {uint32(60), uint32(90)},
		"PeerGroupPorts":     {[]string{"tcp:85:group:workers"}, []string{"tcp:86:group:workers"}},
		"PeerGroupMembers":   {[]string{"workers:a"}, []string{"workers:b"}},
		"PidsLimit":          {uint32(64), uint32(128)},
		"DiskLimitBytes":     {uint64(1 << 20), uint64(2 << 20)},
		"DiskLimitAction":    {DiskActionReport, DiskActionStop},
	}
}

// Every field outside the hash comes from the current declaration, set or unset.
// A field added later needs a value in unhashedValues.
func TestRollbackSpecTakesEveryUnhashedField(t *testing.T) {
	values := unhashedValues()
	// Fields in the hash for which the "x" below is not a value.
	hashed := map[string]any{"RunAs": "1000", "NoNewPrivs": NoNewPrivsOn, "ReadonlyRootfs": true}
	base := Spec{Name: "web", Image: "web:1", Restart: "always", Network: NetworkPod, DiskLimitBytes: mib} // disk_limit_action needs one
	with := func(image string, field int, v any) Spec {
		s := base
		s.Image = image
		fv := reflect.ValueOf(&s).Elem().Field(field)
		if v == nil {
			fv.SetZero()
		} else {
			fv.Set(reflect.ValueOf(v))
		}
		return s
	}
	typ := reflect.TypeFor[Spec]()
	for i := range typ.NumField() {
		name := typ.Field(i).Name
		// Secrets: hashed by tag, see the test above. Unfiltered: the healthy one's.
		// ImagePullSecret: depends on the images, see TestRollbackPullSecret.
		if name == "Name" || name == "Secrets" || name == "Unfiltered" || name == "ImagePullSecret" {
			continue
		}
		v, ok := values[name]
		if !ok {
			var other any = "x"
			if typ.Field(i).Type.Kind() == reflect.Slice {
				other = []string{"x"}
			}
			if v, ok := hashed[name]; ok {
				other = v
			}
			if !reflect.TypeOf(other).AssignableTo(typ.Field(i).Type) || specHash(with("web:1", i, other)) == specHash(base) {
				t.Errorf("%s is outside the hash and has no values in this test", name)
			}
			continue
		}
		delete(values, name)
		if specHash(with("web:1", i, v[0])) != specHash(with("web:1", i, v[1])) {
			t.Errorf("%s is in the hash", name)
		}
		for _, c := range [][2]any{{v[0], v[1]}, {v[0], nil}, {nil, v[1]}} {
			good, desired := with("web:1", i, c[0]), with("web:2", i, c[1])
			want := desired
			want.Image = "web:1"
			if got, err := rollbackSpec(&good, desired); err != nil || !reflect.DeepEqual(got, want) {
				t.Errorf("%s %v -> %v: rollback spec %+v, %v", name, c[0], c[1], got, err)
			}
		}
	}
	if len(values) != 0 {
		t.Errorf("no such fields: %v", values)
	}
}

// The last healthy declaration and the failed attempt outlive the agent.
func TestRolloutSurvivesAgentRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rollout.json")
	rt := failed(t, WithRolloutRecord(path))
	c := rt.wantRuns("web:1")
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("record: %v, %v", fi, err)
	}

	rt.restartAgent(WithRolloutRecord(path))
	rt.apply(version("web:2", 2))
	if got := rt.wantRuns("web:1"); got.Id != c.Id {
		t.Fatal("recreated after the agent restart")
	}
	rt.wantUpdate(UpdateRolledBack, "last exit 3 Error")

	// An attempt pending over a restart starts its deadline again.
	rt.apply(version("web:3", 3))
	rt.crashFor("web:3", 50*time.Second)
	rt.advance(time.Hour)
	rt.restartAgent(WithRolloutRecord(path))
	rt.apply(version("web:3", 3))
	rt.wantUpdate(UpdatePending, "")
	rt.crashFor("web:3", 60*time.Second)
	rt.wantRuns("web:1")

	// A container no longer declared leaves nothing behind.
	if err := rt.e.Apply(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var rec rolloutRecord
	if err := json.Unmarshal(data, &rec); err != nil || len(rec.Containers) != 0 {
		t.Fatalf("record after the removal: %s, %v", data, err)
	}
}

// The record names no field outside the hash that a rollback takes from the current
// declaration anyway: an older agent that does not know one refuses the whole
// record. So does the file of an agent that still wrote them, once this one has
// converged, and what else it says stays.
func TestRolloutRecordHasNoUnhashedField(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rollout.json")
	rt := newRolloutTest(t, WithRolloutRecord(path))
	set := func(s Spec) Spec {
		for name, v := range unhashedValues() {
			reflect.ValueOf(&s).Elem().FieldByName(name).Set(reflect.ValueOf(v[0]))
		}
		return s
	}
	web := func(image string) Spec {
		return Spec{Name: "web", Image: image, Restart: "always", Network: NetworkPod}
	}
	type object = map[string]any
	read := func() (rec object, good object) {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, &rec); err != nil {
			t.Fatal(err)
		}
		return rec, rec["containers"].([]any)[0].(object)["good"].(object)
	}
	check := func() {
		t.Helper()
		_, good := read()
		if want := (object{"name": "web", "image": "web:1", "restart": "always", "network": NetworkPod}); !reflect.DeepEqual(good, want) {
			t.Errorf("recorded declaration %v, want %v", good, want)
		}
	}
	rt.apply(set(web("web:1")))
	rt.after(healthyAfter)
	check()
	rt.apply(set(web("web:2")))
	rt.crashFor("web:2", 60*time.Second)
	rt.wantUpdate(UpdateRolledBack, "")
	id := rt.wantRuns("web:1").Id
	check()

	// As an earlier agent wrote it.
	rec, good := read()
	data, err := json.Marshal(set(web("web:1")))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &good); err != nil { // into the object in rec
		t.Fatal(err)
	}
	if data, err = json.Marshal(rec); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "pids_limit") {
		t.Fatalf("fixture has no unhashed field: %s", data)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	rt.restartAgent(WithRolloutRecord(path))
	rt.apply(set(web("web:2")))
	check()
	rt.wantUpdate(UpdateRolledBack, "last exit 3")
	if got := rt.wantRuns("web:1").Id; got != id {
		t.Errorf("container %s replaced by %s", id, got)
	}
}

// A field that hashes as if it were not set leaves the record with the declaration
// too, also in a restarted agent.
func TestRolloutRecordFollowsAnEqualDeclaration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rollout.json")
	rt := newRolloutTest(t, WithRolloutRecord(path))
	recorded := func() string {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	explicit := version("web:1", 1)
	explicit.UserNamespace, explicit.NoNewPrivs = UserNamespaceHost, NoNewPrivsOff
	for _, restart := range []bool{false, true} {
		rt.apply(explicit)
		rt.after(healthyAfter)
		if rec := recorded(); !strings.Contains(rec, "user_namespace") || !strings.Contains(rec, "no_new_privs") {
			t.Fatalf("not recorded: %s", rec)
		}
		id := rt.wantRuns("web:1").Id
		if restart {
			rt.restartAgent(WithRolloutRecord(path))
		}
		rt.apply(version("web:1", 2))
		if rt.wantRuns("web:1").Id != id {
			t.Fatal("recreated: the hashes differ")
		}
		if rec := recorded(); strings.Contains(rec, "user_namespace") || strings.Contains(rec, "no_new_privs") || !strings.Contains(rec, "web:1") {
			t.Errorf("restart %v: still recorded: %s", restart, rec)
		}
	}
}

// A converge that finds nothing new writes no record: there is one every few seconds.
func TestRolloutRecordNotWrittenAgain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rollout.json")
	rt := newRolloutTest(t, WithRolloutRecord(path))
	s := version("web:1", 1)
	for name, v := range unhashedValues() {
		reflect.ValueOf(&s).Elem().FieldByName(name).Set(reflect.ValueOf(v[0]))
	}
	s.Network = NetworkPod
	rt.apply(s)
	rt.after(healthyAfter)
	for _, restart := range []bool{false, true} {
		if restart {
			rt.restartAgent(WithRolloutRecord(path))
			rt.apply(s) // writes once, for what an earlier agent may have left in it
		}
		if err := os.Remove(path); err != nil {
			t.Fatalf("restart %v: %v", restart, err)
		}
		rt.apply(s)
		rt.after(healthyAfter)
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("restart %v: written again (%v)", restart, err)
		}
		if restart {
			break
		}
		s2 := s
		s2.Image = "web:2" // writes it again, for the restart
		rt.apply(s2)
		rt.after(healthyAfter)
		s = s2
	}
}

func TestUnusableRolloutRecordIsNone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rollout.json")
	if err := os.WriteFile(path, []byte(`{"version":1,"containers":[{"name":""}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	rt := newRolloutTest(t, WithRolloutRecord(path))
	rt.apply(version("web:1", 1))
	rt.wantRuns("web:1")
	rt.after(healthyAfter)
	if got, err := readRollouts(path); err != nil || got["web"] == nil || got["web"].good == nil {
		t.Fatalf("record not replaced: %v, %v", got, err)
	}
}

// A container the runtime cannot create or start fails too, with the error.
func TestUpdateThatCannotBeCreatedRollsBack(t *testing.T) {
	rt := newRolloutTest(t)
	ctx := context.Background()
	rt.apply(version("web:1", 1))
	rt.after(healthyAfter)
	rt.f.images["web:2"] = true
	rt.f.runErr = errors.New("no such device")
	if err := rt.e.Apply(ctx, []Spec{version("web:2", 2)}); err == nil {
		t.Fatal("no error")
	}
	rt.wantUpdate(UpdatePending, "") // listed although it has no container
	for range 59 {
		rt.advance(time.Second)
		rt.f.runErr = errors.New("no such device")
		_ = rt.e.Converge(ctx)
	}
	rt.f.runErr = nil
	rt.after(time.Second)
	rt.wantRuns("web:1")
	rt.wantUpdate(UpdateRolledBack, "no such device")
}

// The wait for the pod network does not use up the deadline, and the rolled back
// container goes through the gate with its own ports.
func TestUpdateDeadlineWaitsForPodNetwork(t *testing.T) {
	g := &fakeGate{ready: true}
	rt := newRolloutTest(t, WithNetworkGate(g.check))
	ctx := context.Background()
	pod := func(image, port string, rev uint64) Spec {
		s := version(image, rev)
		s.Network, s.Ports = NetworkPod, []string{port}
		return s
	}
	start := func() {
		t.Helper()
		if err := rt.e.StartReady(ctx); err != nil {
			t.Fatal(err)
		}
	}
	rt.apply(pod("web:1", "tcp:80", 1))
	start()
	rt.after(healthyAfter)

	g.ready = false
	rt.apply(pod("web:2", "tcp:81", 2))
	for range 50 {
		rt.after(10 * time.Second)
		start()
	}
	rt.wantUpdate(UpdatePending, "")
	if c := rt.f.byName("web"); c.Image.Image != "web:2" || c.State != criapi.ContainerState_CONTAINER_CREATED {
		t.Fatalf("while the network waits: %+v", c)
	}
	g.ready = true
	start()
	for range 60 {
		if c := rt.f.byName("web"); c.Image.Image == "web:2" && c.State == criapi.ContainerState_CONTAINER_RUNNING {
			rt.f.crash("web", 1, "Error", rt.clock, rt.clock)
		}
		rt.after(time.Second)
		start()
	}
	rt.wantRuns("web:1")
	eps, err := rt.e.Endpoints(ctx)
	if err != nil || len(eps) != 1 || eps[0].Ports[0].Port != 80 {
		t.Fatalf("endpoints = %+v, %v; want web:1's port", eps, err)
	}
}

// The engine asks for the converges the verdicts need.
func TestUpdateArmsWake(t *testing.T) {
	rt := newRolloutTest(t)
	rt.apply(version("web:1", 1))
	if want := rt.clock.Add(healthyAfter); !rt.e.wakeAtT.Equal(want) {
		t.Fatalf("wake at %s, want %s", rt.e.wakeAtT, want)
	}
}

func TestValidateUpdateDeadline(t *testing.T) {
	for _, c := range []struct {
		deadline uint32
		restart  string
		ok       bool
	}{{0, "never", true}, {60, "always", true}, {3600, "always", true}, {59, "always", false}, {3601, "always", false}, {60, "never", false}, {60, "", false}} {
		if err := (Spec{Name: "a", Image: "i", Restart: c.restart, UpdateDeadline: c.deadline}).Validate(); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c, err)
		}
	}
}

// Stopping the old container may take longer than the deadline.
func TestUpdateDeadlineCountsFromTheFirstStart(t *testing.T) {
	rt := newRolloutTest(t)
	rt.apply(version("web:1", 1))
	rt.after(healthyAfter)
	rt.f.stopHook = func() { rt.advance(90 * time.Second) }
	rt.apply(version("web:2", 2))
	rt.after(0)
	rt.wantRuns("web:2")
	rt.wantUpdate(UpdatePending, "")
	rt.after(healthyAfter)
	rt.wantUpdate("", "")
	rt.wantRuns("web:2")
}

// An update that cannot be created, applied over a broken one, does not leave the
// node with nothing, and is not given up.
func TestUncreatableUpdateOverABrokenOne(t *testing.T) {
	rt := newRolloutTest(t)
	rt.apply(version("web:1", 1))
	rt.after(healthyAfter)
	rt.apply(version("web:2", 2))
	rt.f.crash("web", 3, "Error", rt.clock, rt.clock)
	rt.f.pullErr = errors.New("no such tag")
	rt.apply2(version("web:3", 3))
	rt.e.pullWG.Wait()
	rt.wantRuns("web:1")
	rt.wantUpdate(UpdatePending, "no such tag")
	if st := statusOf(t, rt.e, "web"); st.Pull.Image != "web:3" || st.Pull.State != PullStateFailed {
		t.Fatalf("pull = %+v, want web:3's", st.Pull)
	}
}

// The old container exits, or the node reboots, while the update's image is
// pulled: the old one comes back at once, and however long the pull takes the
// update gets its run afterwards.
func TestLongPullIsNotGivenUp(t *testing.T) {
	for _, reboot := range []bool{false, true} {
		path := filepath.Join(t.TempDir(), "rollout.json")
		rt := newRolloutTest(t, WithRolloutRecord(path))
		rt.apply(version("web:1", 1))
		rt.after(healthyAfter)
		gate := make(chan struct{})
		rt.f.imu.Lock()
		rt.f.pullGate = gate
		rt.f.imu.Unlock()
		rt.apply2(version("web:2", 2))
		rt.f.crash("web", 137, "Unknown", rt.clock, rt.clock)
		if reboot {
			rt.restartAgent(WithRolloutRecord(path))
			rt.apply2(version("web:2", 2))
		}
		rt.after(restartBackoffBase)
		old := rt.wantRuns("web:1")
		rt.wantUpdate(UpdatePending, "pulling web:2")
		for range 100 {
			rt.after(time.Minute)
		}
		if c := rt.wantRuns("web:1"); c.Id != old.Id {
			t.Fatal("the old container was recreated during the pull")
		}
		close(gate)
		rt.e.pullWG.Wait()
		rt.after(0)
		rt.wantRuns("web:2")
		rt.after(healthyAfter)
		rt.wantUpdate("", "")
	}
}

// The same while the update's secret is missing; the converge says so.
func TestUpdateWithoutItsSecretHasNotBegun(t *testing.T) {
	rt := newRolloutTest(t)
	ctx := context.Background()
	rt.apply(version("web:1", 1))
	rt.after(healthyAfter)
	rt.f.images["web:2"] = true
	rt.f.crash("web", 1, "Error", rt.clock, rt.clock)
	s := version("web:2", 2)
	s.SecretEnv = []string{"K=a"}
	for range 10 {
		rt.advance(time.Minute)
		if err := rt.e.Apply(ctx, []Spec{s}); err == nil {
			t.Fatal("no error for the missing secret")
		}
	}
	rt.wantRuns("web:1")
	rt.wantUpdate(UpdatePending, "secret")
	s.Secrets = map[string]Secret{"a": {Value: "v", Tag: "1"}}
	rt.apply(s)
	rt.wantRuns("web:2")
}

// The stand-in goes through the pod network's gate too.
func TestStandInWaitsForPodNetwork(t *testing.T) {
	g := &fakeGate{ready: true}
	rt := newRolloutTest(t, WithNetworkGate(g.check))
	ctx := context.Background()
	s := version("web:1", 1)
	s.Network = NetworkPod
	rt.apply(s)
	if err := rt.e.StartReady(ctx); err != nil {
		t.Fatal(err)
	}
	rt.after(healthyAfter)
	rt.f.pullErr = errors.New("registry down")
	s.Image, s.Revision = "web:2", 2
	rt.apply2(s)
	rt.f.crash("web", 1, "Error", rt.clock, rt.clock)
	rt.after(restartBackoffBase)
	rt.after(time.Second)
	if err := rt.e.StartReady(ctx); err != nil {
		t.Fatal(err)
	}
	rt.wantRuns("web:1")
}

// A rotated secret does not bring a rolled back update back; a container that
// uses it is recreated with the new value.
func TestSecretRotationKeepsTheRollback(t *testing.T) {
	spec := func(image, tag string, rev uint64) Spec {
		s := version(image, rev)
		s.SecretEnv, s.Secrets = []string{"K=a"}, map[string]Secret{"a": {Value: "v" + tag, Tag: tag}}
		return s
	}
	path := filepath.Join(t.TempDir(), "rollout.json")
	rt := newRolloutTest(t, WithRolloutRecord(path))
	rt.apply(spec("web:1", "1", 1))
	rt.after(healthyAfter)
	rt.apply(spec("web:2", "1", 2))
	rt.crashFor("web:2", 60*time.Second)
	old := rt.wantRuns("web:1")
	rt.apply(spec("web:2", "2", 2))
	c := rt.wantRuns("web:1")
	if c.Id == old.Id || rt.f.envs[c.Id][0].Value != "v2" {
		t.Fatalf("the rolled back container has env %v", rt.f.envs[c.Id])
	}
	rt.wantUpdate(UpdateRolledBack, "")
	// Deleted after it was rotated: the container is still the healthy one's,
	// though no hash known now matches its label.
	gone := spec("web:2", "", 2)
	gone.Secrets = nil
	if err := rt.e.Apply(context.Background(), []Spec{gone}); err == nil {
		t.Fatal("no error for the missing secret")
	}
	if got := rt.wantRuns("web:1"); got.Id != c.Id {
		t.Fatal("recreated")
	}
	rt.wantUpdate(UpdateRolledBack, "")
	rt.restartAgent(WithRolloutRecord(path))
	_ = rt.e.Apply(context.Background(), []Spec{gone}) // the secret is still missing
	if got := rt.wantRuns("web:1"); got.Id != c.Id {
		t.Fatal("recreated after the agent restart")
	}
	rt.wantUpdate(UpdateRolledBack, "")
}

// A new attempt of a container waiting in a long backoff gets a run first.
func TestUpdateDeadlineSkipsAnOlderBackoff(t *testing.T) {
	rt := newRolloutTest(t)
	rt.apply(version("web:1", 1))
	rt.after(healthyAfter)
	s := version("web:2", 2)
	s.UpdateDeadline = 0
	rt.apply(s)
	rt.crashFor("web:2", 5*time.Minute+20*time.Second) // waits 300s from 310s on
	rt.apply(version("web:2", 3))
	for range 300 {
		rt.after(time.Second)
	}
	rt.wantRuns("web:2")
	rt.after(healthyAfter)
	rt.wantUpdate("", "")
}

// A port another container declares, before or after the rollback, is that one's;
// the rolled back container keeps running without it and has it again once free.
func TestRollbackYieldsAnothersPort(t *testing.T) {
	ctx := context.Background()
	pod := func(name, image string, ports ...string) Spec {
		s := version(image, 1)
		s.Name, s.Network, s.Ports = name, NetworkPod, ports
		return s
	}
	for _, before := range []bool{true, false} {
		rt := newRolloutTest(t)
		web2, zproxy := pod("web", "web:2", "tcp:81"), pod("zproxy", "p:1", "tcp:80")
		set := func(specs ...Spec) {
			t.Helper()
			if err := applySettled(ctx, rt.e, specs); err != nil {
				t.Fatal(err)
			}
		}
		wantPorts := func(name string, want ...string) {
			t.Helper()
			eps, err := rt.e.Endpoints(ctx)
			if err != nil {
				t.Fatal(err)
			}
			ports, _ := ParsePorts(want)
			i := slices.IndexFunc(eps, func(ep Endpoint) bool { return ep.Name == name })
			if i < 0 || !slices.Equal(eps[i].Ports, ports) {
				t.Fatalf("before=%v: endpoints %+v, want %s with %v", before, eps, name, want)
			}
		}
		set(pod("web", "web:1", "tcp:80", "tcp:90"))
		rt.after(healthyAfter)
		if before {
			set(web2, zproxy)
		} else {
			set(web2)
		}
		rt.crashFor("web:2", 60*time.Second)
		old := rt.wantRuns("web:1")
		if !before {
			wantPorts("web", "tcp:80", "tcp:90")
			set(web2, zproxy)
			rt.after(time.Minute)
		}
		wantPorts("web", "tcp:90")
		wantPorts("zproxy", "tcp:80")
		rt.wantUpdate(UpdateRolledBack, "without its ports [{tcp 80}]")
		set(web2)
		wantPorts("web", "tcp:80", "tcp:90")
		if c := rt.wantRuns("web:1"); c.Id != old.Id {
			t.Fatalf("before=%v: the healthy container was replaced", before)
		}
	}
}

// Two containers that swapped ports and both failed have their old ones back.
func TestRollbackOfSwappedPorts(t *testing.T) {
	rt := newRolloutTest(t)
	for name, ports := range map[string][2]string{"a": {"tcp:80", "tcp:81"}, "b": {"tcp:81", "tcp:80"}} {
		good := Spec{Name: name, Image: "x:1", Restart: "always", Network: NetworkPod, Ports: ports[:1]}
		s := good
		s.Image, s.Ports, s.UpdateDeadline = "x:2", ports[1:], 60
		rt.e.desired[name] = s
		rt.e.rollouts[name] = &rollout{good: &good, goodHash: specHash(good), attempt: attemptOf(s), failed: true, back: true}
	}
	for name, s := range rt.e.desired {
		ports, _ := ParsePorts(rt.e.effective(s).Ports)
		if kept, yielded := rt.e.yieldPorts(s, ports); len(kept) != 1 || len(yielded) != 0 {
			t.Errorf("%s keeps %v, yields %v", name, kept, yielded)
		}
	}
}

// A secret deleted while the current declaration references it does not come back
// with the healthy declaration, nor after a later one drops the reference, nor
// from the record. One only the healthy declaration references keeps its value.
func TestRollbackDoesNotReviveADeletedSecret(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rollout.json")
	rt := newRolloutTest(t, WithRolloutRecord(path))
	ctx := context.Background()
	s := version("web:1", 1)
	s.SecretEnv = []string{"A=a", "B=b"}
	s.Secrets = map[string]Secret{"a": {Value: "withdrawn", Tag: "1"}, "b": {Value: "kept", Tag: "1"}}
	rt.apply(s)
	rt.after(healthyAfter)
	s.Image, s.Revision, s.SecretEnv = "web:2", 2, []string{"A=a"}
	s.Secrets = map[string]Secret{"a": {Value: "withdrawn", Tag: "1"}}
	rt.apply(s)
	rt.crashFor("web:2", 60*time.Second)
	c := rt.wantRuns("web:1")

	s.Secrets = nil // a is deleted: what runs stays, but cannot be created again
	if err := rt.e.Apply(ctx, []Spec{s}); err == nil {
		t.Fatal("no error for the missing secret")
	}
	if got := rt.wantRuns("web:1"); got.Id != c.Id {
		t.Fatal("recreated")
	}
	rt.wantUpdate(UpdateRolledBack, "secret")
	data, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(data), "withdrawn") || !strings.Contains(string(data), "kept") {
		t.Fatalf("record: %s, %v", data, err)
	}

	s.Image, s.Revision, s.SecretEnv = "web:3", 3, nil
	rt.apply(s)
	for range 60 {
		if c := rt.f.byName("web"); c.Image.Image == "web:3" && c.State == criapi.ContainerState_CONTAINER_RUNNING {
			rt.f.crash("web", 3, "Error", rt.clock, rt.clock)
		}
		rt.advance(time.Second)
		_ = rt.e.Converge(ctx) // the last one cannot create web:1
	}
	if c := rt.f.byName("web"); c.Image.Image != "web:3" {
		t.Fatalf("web:1 runs with env %v", rt.f.envs[c.Id])
	}
	rt.wantUpdate(UpdateFailed, "not rolled back yet: ")
}

// While the healthy declaration's image is not there, the update's container is
// what the node has, and the status says so.
func TestUpdateIsNotRolledBackUntilTheContainerIs(t *testing.T) {
	rt := newRolloutTest(t)
	rt.apply(version("web:1", 1))
	rt.after(healthyAfter)
	rt.apply(version("web:2", 2))
	rt.f.imu.Lock()
	delete(rt.f.images, "web:1")
	rt.f.pullErr = errors.New("registry down")
	rt.f.imu.Unlock()
	rt.after(20 * time.Second)
	rt.crashFor("web:2", 40*time.Second)
	rt.e.pullWG.Wait()
	if c := rt.f.byName("web"); c.Image.Image != "web:2" {
		t.Fatalf("runs %+v", c)
	}
	rt.wantUpdate(UpdateFailed, "not rolled back yet: pull of web:1 failed: registry down")
	// Until then the update goes on: it may recover, and nothing else can run.
	creates := rt.f.creates
	rt.crashFor("web:2", restartBackoffMax)
	if c := rt.f.byName("web"); c.Image.Image != "web:2" || rt.f.creates == creates {
		t.Fatalf("the update is not restarted: %+v", c)
	}
	rt.f.imu.Lock()
	rt.f.pullErr = nil
	rt.f.imu.Unlock()
	rt.after(pullBackoffMax)
	rt.e.pullWG.Wait()
	rt.after(0)
	rt.wantRuns("web:1")
	rt.wantUpdate(UpdateRolledBack, "")
}

// A container without a deadline is recorded once healthy, for a later update that
// has one; what it does not do is fail, wait or go back.
func TestRecordOfAContainerWithoutDeadline(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rollout.json")
	rt := newRolloutTest(t, WithRolloutRecord(path))
	plain := func(image string) Spec { return Spec{Name: "web", Image: image, Restart: "always"} }
	recorded := func() *rollout {
		t.Helper()
		r, err := readRollouts(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			t.Fatal(err)
		}
		return r["web"]
	}
	rt.apply(plain("web:1"))
	rt.after(healthyAfter - time.Second)
	if r := recorded(); r != nil {
		t.Fatalf("recorded before it was healthy: %+v", r)
	}
	rt.after(time.Second)
	if r := recorded(); r == nil || !reflect.DeepEqual(*r.good, plain("web:1")) || r.goodHash != specHash(plain("web:1")) || r.failed {
		t.Fatalf("record = %+v", r)
	}
	rt.apply(plain("web:2"))
	rt.crashFor("web:2", 10*time.Minute)
	if c := rt.f.byName("web"); c.Image.Image != "web:2" {
		t.Fatalf("runs %+v", c)
	}
	rt.wantUpdate("", "")
	if r := recorded(); r.good.Image != "web:1" || r.failed {
		t.Fatalf("record = %+v", r)
	}
	// Its image pull stands alone too: nothing runs instead of it.
	rt.f.imu.Lock()
	rt.f.pullErr = errors.New("registry down")
	rt.f.imu.Unlock()
	rt.f.crash("web", 1, "Error", rt.clock, rt.clock)
	rt.apply2(plain("web:3"))
	rt.e.pullWG.Wait()
	rt.after(time.Hour)
	rt.e.pullWG.Wait()
	if c := rt.f.byName("web"); c.Image.Image != "web:2" || c.State != criapi.ContainerState_CONTAINER_EXITED {
		t.Fatalf("runs %+v", c)
	}
	rt.wantUpdate("", "")
	rt.f.imu.Lock()
	rt.f.pullErr = nil
	rt.f.imu.Unlock()

	rt.restartAgent(WithRolloutRecord(path))
	rt.apply(version("web:4", 4))
	rt.crashFor("web:4", 60*time.Second)
	rt.wantRuns("web:1")
	rt.wantUpdate(UpdateRolledBack, "")
}

// A container that never starts is EXITED (StartError) and backs off like any
// other; its own backoff does not put the deadline off.
func TestUpdateThatNeverStartsRollsBack(t *testing.T) {
	rt := newRolloutTest(t)
	ctx := context.Background()
	rt.apply(version("web:1", 1))
	rt.after(healthyAfter)
	rt.f.images["web:2"] = true
	next := version("web:2", 2)
	step := func(converge func() error) {
		creates := rt.f.creates
		rt.f.startErr = errors.New("no such file")
		_ = converge()
		if c := rt.f.byName("web"); rt.f.creates != creates && c.Image.Image == "web:2" {
			rt.f.crash("web", 128, "StartError", time.Unix(0, 0), rt.clock)
		}
	}
	step(func() error { return rt.e.Apply(ctx, []Spec{next}) })
	for range 59 {
		rt.advance(time.Second)
		step(func() error { return rt.e.Converge(ctx) })
	}
	rt.wantUpdate(UpdatePending, "")
	rt.f.startErr = nil
	rt.after(time.Second)
	rt.wantRuns("web:1")
	rt.wantUpdate(UpdateRolledBack, "StartError")
}

// A container listed as running is not healthy for the time the rest of the
// converge took: it may have exited since.
func TestHealthIsJudgedAtTheListing(t *testing.T) {
	rt := newRolloutTest(t)
	ctx := context.Background()
	rt.apply(version("web:1", 1))
	s := version("web:1", 1)
	pods, ctrs, err := rt.e.managed(ctx)
	if err != nil {
		t.Fatal(err)
	}
	seen := rt.clock.Add(5 * time.Second)
	rt.advance(time.Hour)
	rt.e.mu.Lock()
	defer rt.e.mu.Unlock()
	if _, err := rt.e.rolloutStep(ctx, seen, s, pods["web"], ctrs["web"]); err != nil {
		t.Fatal(err)
	}
	if r := rt.e.rollouts["web"]; r.good != nil || r.failed {
		t.Fatalf("judged by a later clock: good %v, failed %v", r.good, r.failed)
	}
}

// Of two containers that went back to the same port, the one that became healthy
// later has it, also after an agent restart, whatever their revisions are.
func TestRolledBackContainersDoNotShareAPort(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rollout.json")
	rt := newRolloutTest(t, WithRolloutRecord(path))
	pod := func(name, image string, revision uint64, port string) Spec {
		s := version(image, revision)
		s.Name, s.Network, s.Ports = name, NetworkPod, []string{port}
		return s
	}
	apply := func(specs ...Spec) {
		t.Helper()
		if err := applySettled(context.Background(), rt.e, specs); err != nil {
			t.Fatal(err)
		}
	}
	fail := func(name, image string) {
		t.Helper()
		for range 60 {
			if c := rt.f.byName(name); c.Image.Image == image && c.State == criapi.ContainerState_CONTAINER_RUNNING {
				rt.f.crash(name, 3, "Error", rt.clock, rt.clock)
			}
			rt.after(time.Second)
		}
		if c := rt.f.byName(name); c.Image.Image == image {
			t.Fatalf("%s did not go back", name)
		}
	}
	a2 := pod("a", "a:2", 6, "tcp:81")
	apply(pod("a", "a:1", 5, "tcp:80"))
	rt.after(healthyAfter)
	apply(a2)
	fail("a", "a:2")
	b1 := pod("b", "b:1", 0, "tcp:80") // no deadline, so no revision
	b1.UpdateDeadline = 0
	apply(a2, b1)
	rt.after(healthyAfter)
	b2 := pod("b", "b:2", 8, "tcp:82")
	apply(a2, b2)
	fail("b", "b:2")
	for _, restart := range []bool{false, true} {
		if restart {
			rt.restartAgent(WithRolloutRecord(path))
			apply(a2, b2)
		}
		eps, err := rt.e.Endpoints(context.Background())
		if err != nil || len(eps) != 2 || len(eps[0].Ports) != 0 || len(eps[1].Ports) != 1 || eps[1].Ports[0].Port != 80 {
			t.Fatalf("restart=%v: endpoints %+v, %v; want only b with port 80", restart, eps, err)
		}
	}
}

// The same through a converge: web is listed as running, then exits while the
// other containers of that converge are torn down.
func TestExitDuringALongConvergeIsNotHealthy(t *testing.T) {
	ctx := context.Background()
	other := func(name, image string) Spec { return Spec{Name: name, Image: image, Restart: "always"} }
	for range 20 { // the order within a converge is random
		rt := newRolloutTest(t)
		for _, image := range []string{"x:1", "x:2", "web:1"} {
			rt.f.images[image] = true
		}
		web := version("web:1", 1)
		if err := rt.e.Apply(ctx, []Spec{web, other("a", "x:1"), other("b", "x:1"), other("c", "x:1")}); err != nil {
			t.Fatal(err)
		}
		rt.advance(5 * time.Second)
		// The fake lists its live containers: web's state in this converge is
		// what it was at the listing only if the listing has a copy of it.
		c := rt.f.byName("web")
		rt.f.stopHook = func() {
			rt.advance(40 * time.Second)
			if rt.f.ctrs[c.Id] == c {
				exited := criapi.Container{Id: c.Id, PodSandboxId: c.PodSandboxId, Metadata: c.Metadata, Image: c.Image,
					Labels: c.Labels, Annotations: c.Annotations, State: criapi.ContainerState_CONTAINER_EXITED}
				rt.f.ctrs[c.Id] = &exited
			}
		}
		if err := rt.e.Apply(ctx, []Spec{web, other("a", "x:2"), other("b", "x:2"), other("c", "x:2")}); err != nil {
			t.Fatal(err)
		}
		if r := rt.e.rollouts["web"]; r.good != nil {
			t.Fatal("recorded as healthy after 5s of running")
		}
	}
}

// What ensure refuses before the teardown keeps an update from beginning too.
func TestUpdateWithAnUnusableVolumeHasNotBegun(t *testing.T) {
	root := t.TempDir()
	rt := newRolloutTest(t, WithVolumeRoot(root))
	rt.apply(version("web:1", 1))
	rt.after(healthyAfter)
	if err := os.WriteFile(filepath.Join(root, "data"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	rt.f.images["web:2"] = true
	rt.f.crash("web", 1, "Error", rt.clock, rt.clock)
	s := version("web:2", 2)
	s.Volumes = []string{"data:/data"}
	if err := rt.e.Apply(context.Background(), []Spec{s}); err == nil {
		t.Fatal("no error")
	}
	rt.advance(restartBackoffBase)
	_ = rt.e.Converge(context.Background())
	rt.wantRuns("web:1")
	rt.wantUpdate(UpdatePending, "not begun: ")
}

// profileOf is the seccomp profile web's container was created with.
func (rt *rolloutTest) profileOf() criapi.SecurityProfile_ProfileType {
	rt.t.Helper()
	return rt.f.linux[rt.f.byName("web").Id].SecurityContext.Seccomp.ProfileType
}

// preSeccomp makes web's container one from an agent that predates seccomp.
func (rt *rolloutTest) preSeccomp() { delete(rt.f.byName("web").Labels, labelSeccomp) }

// What was healthy unconfined, before seccomp was the default, goes back
// unconfined: under the filter it could fail as the update did.
func TestRollbackToAContainerFromBeforeSeccomp(t *testing.T) {
	rt := newRolloutTest(t)
	rt.apply(version("web:1", 1))
	rt.preSeccomp()
	rt.after(healthyAfter)
	rt.apply(version("web:2", 2))
	if p := rt.profileOf(); p != criapi.SecurityProfile_RuntimeDefault {
		t.Fatalf("the update runs with %v", p)
	}
	rt.crashFor("web:2", 60*time.Second)
	rt.wantRuns("web:1")
	rt.wantUpdate(UpdateRolledBack, "")
	if p := rt.profileOf(); p != criapi.SecurityProfile_Unconfined {
		t.Fatalf("went back with %v", p)
	}
	// Declaring web:1 again leaves the healthy container alone.
	id := rt.f.byName("web").Id
	rt.apply(version("web:1", 3))
	rt.after(healthyAfter)
	rt.wantUpdate("", "")
	if got := rt.wantRuns("web:1").Id; got != id {
		t.Fatalf("the healthy container %s was replaced by %s", id, got)
	}
}

// Only the filter is the update: it is undone like any other.
func TestRollbackOfDeclaringSeccomp(t *testing.T) {
	rt := newRolloutTest(t)
	rt.apply(version("web:1", 1))
	rt.preSeccomp()
	rt.after(healthyAfter)
	s := version("web:1", 2)
	s.Seccomp = SeccompRuntimeDefault
	rt.apply(s)
	for range 60 {
		if c := rt.f.byName("web"); rt.profileOf() == criapi.SecurityProfile_RuntimeDefault && c.State == criapi.ContainerState_CONTAINER_RUNNING {
			rt.f.crash("web", 3, "Error", rt.clock, rt.clock)
		}
		rt.after(time.Second)
	}
	rt.wantRuns("web:1")
	rt.wantUpdate(UpdateRolledBack, "")
	if p := rt.profileOf(); p != criapi.SecurityProfile_Unconfined {
		t.Fatalf("went back with %v", p)
	}
}

// Once the same declaration has been healthy under the filter, going back to it
// keeps the filter.
func TestRollbackAfterTheFilterWasHealthy(t *testing.T) {
	rt := newRolloutTest(t)
	rt.apply(version("web:1", 1))
	rt.preSeccomp()
	rt.after(healthyAfter)
	rt.f.crash("web", 1, "Error", rt.clock, rt.clock)
	rt.after(time.Hour) // recreated, now under the filter
	rt.wantRuns("web:1")
	rt.after(healthyAfter)
	rt.apply(version("web:2", 2))
	rt.crashFor("web:2", 60*time.Second)
	rt.wantRuns("web:1")
	if p := rt.profileOf(); p != criapi.SecurityProfile_RuntimeDefault {
		t.Fatalf("went back with %v", p)
	}
}

// A version 1 record is from an agent that ran everything unfiltered. The
// upgrade leaves a rolled back container alone, and creates it again as it was.
func TestRolloutRecordFromBeforeSeccomp(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rollout.json")
	rt := failed(t, WithRolloutRecord(path))
	rt.preSeccomp()
	id := rt.wantRuns("web:1").Id
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	old := strings.Replace(string(data), `"version": 2`, `"version": 1`, 1)
	if old == string(data) || strings.Contains(old, "seccomp") || strings.Contains(old, "unfiltered") {
		t.Fatalf("fixture is not a version 1 record: %s", old)
	}
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	rt.restartAgent(WithRolloutRecord(path))
	rt.apply(version("web:2", 2))
	if got := rt.wantRuns("web:1").Id; got != id {
		t.Fatalf("the upgrade replaced %s by %s", id, got)
	}
	rt.wantUpdate(UpdateRolledBack, "")
	rt.f.crash("web", 1, "Error", rt.clock, rt.clock)
	rt.after(time.Hour)
	rt.wantRuns("web:1")
	if p := rt.profileOf(); p != criapi.SecurityProfile_Unconfined {
		t.Fatalf("recreated with %v", p)
	}
}

// A rotated secret that breaks a container from before seccomp is no rollback
// (the value would be the same), so the corrected value is tried.
func TestSecretRotationOfAContainerFromBeforeSeccomp(t *testing.T) {
	with := func(tag string) Spec {
		s := version("web:1", 1)
		s.SecretEnv, s.Secrets = []string{"A=a"}, map[string]Secret{"a": {Value: "v" + tag, Tag: tag}}
		return s
	}
	rt := newRolloutTest(t)
	rt.apply(with("1"))
	rt.preSeccomp()
	rt.after(healthyAfter)
	rt.apply(with("2"))
	rt.crashFor("web:1", 60*time.Second)
	rt.wantUpdate(UpdateFailed, "only secret values changed")
	rt.apply(with("3"))
	rt.after(healthyAfter)
	rt.wantRuns("web:1")
	rt.wantUpdate("", "")
}

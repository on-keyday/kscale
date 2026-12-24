package workload

import (
	"bytes"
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

	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
)

// reboot leaves the runtime as a node reboot does: every container exited and
// every sandbox not ready.
func (f *fakeRuntime) reboot() {
	for _, c := range f.ctrs {
		c.State = criapi.ContainerState_CONTAINER_EXITED
	}
	for _, p := range f.pods {
		p.State = criapi.PodSandboxState_SANDBOX_NOTREADY
	}
}

// recordedEngine is an engine keeping its restore record at path, logging into
// the returned buffer.
func recordedEngine(t *testing.T, f *fakeRuntime, path string) (*Engine, *bytes.Buffer) {
	t.Helper()
	anyFilesystem(t)
	var log bytes.Buffer
	e := NewEngine(f, slog.New(slog.NewTextHandler(&log, nil)), WithRecord(path), WithVolumeRoot(t.TempDir()),
		WithSecretRoot(filepath.Join(t.TempDir(), "secrets")))
	t.Cleanup(e.Close)
	return e, &log
}

func running(f *fakeRuntime, name string) bool {
	c := f.byName(name)
	return c != nil && c.State == criapi.ContainerState_CONTAINER_RUNNING
}

func readRecordFile(t *testing.T, path string) record {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var rec record
	if err := json.Unmarshal(data, &rec); err != nil {
		t.Fatal(err)
	}
	return rec
}

func api() Spec { return Spec{Name: "api", Image: "api:1", Restart: "always"} }

// An Apply leaves the record; after a node reboot a new engine that gets no
// Apply runs the recorded set once the owner restores it, and not before.
func TestRestoreRunsRecordedSetAfterReboot(t *testing.T) {
	f := newFake()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "record.json")
	prev, _ := recordedEngine(t, f, path)
	if err := applySettled(ctx, prev, []Spec{nginx(), api()}); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("record after Apply: %v, %v (want mode 0600)", fi, err)
	}
	prev.Close()
	f.reboot()

	e, log := recordedEngine(t, f, path)
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if running(f, "web") || running(f, "api") || e.Known() {
		t.Fatal("a converge before the restore brought containers back")
	}
	restored, err := e.Restore(ctx, time.Hour)
	if !restored || err != nil {
		t.Fatalf("Restore = %v, %v\n%s", restored, err, log)
	}
	if !running(f, "web") || !running(f, "api") {
		t.Fatalf("recorded set not running after Restore: web %+v api %+v", f.byName("web"), f.byName("api"))
	}
	if !e.Known() || !e.Restored() {
		t.Fatalf("Known %v Restored %v after Restore", e.Known(), e.Restored())
	}
	if !strings.Contains(log.String(), "restoring the last one") {
		t.Fatalf("the restore is not logged:\n%s", log)
	}
	// The restored set is what the periodic converge keeps: a crash heals.
	old := f.byName("api").Id
	f.byName("api").State = criapi.ContainerState_CONTAINER_EXITED
	if err := e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if !running(f, "api") || f.byName("api").Id == old {
		t.Fatal("a container of the restored set was not restarted")
	}
}

// When only the agent restarted, the containers still run: a restore changes
// nothing in the runtime (the recorded specs hash as the pushed ones did).
func TestRestoreLeavesRunningContainers(t *testing.T) {
	f := newFake()
	f.handlers = nodeHandlers() // full declares one
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "record.json")
	prev, _ := recordedEngine(t, f, path)
	full := fullSpec(t)
	full.Mounts, full.Devices, full.EnvFiles = nil, nil, nil // refused, or need the node's files
	deliverIdentity(t, prev, full.Name, time.Hour)
	if err := applySettled(ctx, prev, []Spec{nginx(), full}); err != nil {
		t.Fatal(err)
	}
	prev.Close()
	creates, removes := f.creates, f.removes

	e, _ := recordedEngine(t, f, path)
	if restored, err := e.Restore(ctx, time.Hour); !restored || err != nil {
		t.Fatalf("Restore = %v, %v", restored, err)
	}
	if f.creates != creates || f.removes != removes {
		t.Fatalf("Restore touched running containers: creates %d->%d removes %d->%d", creates, f.creates, removes, f.removes)
	}
}

// An Apply that arrives first is the set: the record is not used.
func TestRestoreAfterApplyDoesNothing(t *testing.T) {
	f := newFake()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "record.json")
	prev, _ := recordedEngine(t, f, path)
	if err := applySettled(ctx, prev, []Spec{nginx(), api()}); err != nil {
		t.Fatal(err)
	}
	prev.Close()
	f.reboot()
	old, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	e, _ := recordedEngine(t, f, path)
	if err := applySettled(ctx, e, []Spec{nginx()}); err != nil {
		t.Fatal(err)
	}
	// Put the record with api back, so that only the Apply keeps it from use.
	if err := os.WriteFile(path, old, 0o600); err != nil {
		t.Fatal(err)
	}
	if restored, err := e.Restore(ctx, time.Hour); restored || err != nil {
		t.Fatalf("Restore after an Apply = %v, %v", restored, err)
	}
	if f.byName("api") != nil || !running(f, "web") || e.Restored() {
		t.Fatalf("the record was used after an Apply: api %+v", f.byName("api"))
	}
}

// The control plane's set replaces a restored one: what only the record held
// goes, and the record becomes the new set.
func TestApplyReplacesRestoredSet(t *testing.T) {
	f := newFake()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "record.json")
	prev, _ := recordedEngine(t, f, path)
	if err := applySettled(ctx, prev, []Spec{nginx(), api()}); err != nil {
		t.Fatal(err)
	}
	prev.Close()
	f.reboot()

	e, log := recordedEngine(t, f, path)
	if restored, err := e.Restore(ctx, time.Hour); !restored || err != nil {
		t.Fatalf("Restore = %v, %v", restored, err)
	}
	if err := e.ApplyAt(ctx, PushOrder{Conn: 1, Gen: 1}, []Spec{nginx()}); err != nil {
		t.Fatal(err)
	}
	if f.byName("api") != nil || !running(f, "web") {
		t.Fatalf("after the control plane's set: api %+v, web running %v", f.byName("api"), running(f, "web"))
	}
	if e.Restored() {
		t.Fatal("still Restored after an Apply")
	}
	if rec := readRecordFile(t, path); len(rec.Containers) != 1 || rec.Containers[0].Name != "web" {
		t.Fatalf("record after the Apply: %+v", rec.Containers)
	}
	if !strings.Contains(log.String(), "replaces the restored one") {
		t.Fatalf("the replacement is not logged:\n%s", log)
	}
}

// A record that is too old, from another version, damaged, or not private is
// not restored, and the log says why; the runtime is left as it is.
func TestRestoreRefusesUnusableRecord(t *testing.T) {
	saved := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	edit := func(fn func(map[string]any)) func(*testing.T, string) {
		return func(t *testing.T, path string) {
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var m map[string]any
			if err := json.Unmarshal(data, &m); err != nil {
				t.Fatal(err)
			}
			fn(m)
			if data, err = json.Marshal(m); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	container := func(m map[string]any, i int) map[string]any {
		return m["containers"].([]any)[i].(map[string]any)
	}
	cases := []struct {
		name   string
		now    time.Time // the restoring engine's clock (zero = saved + 1m)
		damage func(*testing.T, string)
		want   string
	}{
		{name: "too old", now: saved.Add(2 * time.Hour), want: "beyond the 1h0m0s limit"},
		{name: "from the future", now: saved.Add(-2 * time.Hour), want: "beyond the 1h0m0s limit"},
		{name: "other version", damage: edit(func(m map[string]any) { m["version"] = recordVersion + 1 }), want: "version 2, want 1"},
		{name: "no saved_at", damage: edit(func(m map[string]any) { delete(m, "saved_at") }), want: "no saved_at"},
		{name: "unknown field", damage: edit(func(m map[string]any) { container(m, 0)["no_such_field"] = "strict" }), want: "unknown field"},
		{name: "repeated name", damage: edit(func(m map[string]any) { container(m, 0)["name"] = "web" }), want: "empty or repeated"},
		{name: "truncated", damage: func(t *testing.T, path string) {
			data, _ := os.ReadFile(path)
			if err := os.WriteFile(path, data[:len(data)/2], 0o600); err != nil {
				t.Fatal(err)
			}
		}, want: "decode"},
		{name: "trailing data", damage: func(t *testing.T, path string) {
			data, _ := os.ReadFile(path)
			if err := os.WriteFile(path, append(data, "{}"...), 0o600); err != nil {
				t.Fatal(err)
			}
		}, want: "data after the record"},
		{name: "readable by others", damage: func(t *testing.T, path string) {
			if err := os.Chmod(path, 0o644); err != nil {
				t.Fatal(err)
			}
		}, want: "private to its owner"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake()
			ctx := context.Background()
			path := filepath.Join(t.TempDir(), "record.json")
			prev, _ := recordedEngine(t, f, path)
			prev.now = func() time.Time { return saved }
			if err := applySettled(ctx, prev, []Spec{api(), nginx()}); err != nil {
				t.Fatal(err)
			}
			prev.Close()
			f.reboot()
			if tc.damage != nil {
				tc.damage(t, path)
			}
			creates, removes := f.creates, f.removes

			e, log := recordedEngine(t, f, path)
			now := tc.now
			if now.IsZero() {
				now = saved.Add(time.Minute)
			}
			e.now = func() time.Time { return now }
			restored, err := e.Restore(ctx, time.Hour)
			if restored || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Restore = %v, %v; want an error containing %q", restored, err, tc.want)
			}
			if !strings.Contains(log.String(), "restore record is not used") || !strings.Contains(log.String(), tc.want) {
				t.Fatalf("the reason is not logged:\n%s", log)
			}
			if e.Known() || e.Restored() {
				t.Fatal("the engine has a desired set after a refused record")
			}
			if err := e.Converge(ctx); err != nil {
				t.Fatal(err)
			}
			if f.creates != creates || f.removes != removes || len(f.ctrs) != 2 {
				t.Fatalf("a refused record changed the runtime: creates %d->%d removes %d->%d containers %d",
					creates, f.creates, removes, f.removes, len(f.ctrs))
			}
		})
	}
}

// With no limit an old record is restored; with no record nothing is, without
// an error.
func TestRestoreNoLimitAndNoRecord(t *testing.T) {
	f := newFake()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "record.json")
	e, _ := recordedEngine(t, f, path)
	if restored, err := e.Restore(ctx, time.Hour); restored || err != nil || e.Known() {
		t.Fatalf("Restore without a record = %v, %v (known %v)", restored, err, e.Known())
	}
	if err := applySettled(ctx, e, []Spec{nginx()}); err != nil {
		t.Fatal(err)
	}
	f.reboot()
	later, _ := recordedEngine(t, f, path)
	later.now = func() time.Time { return time.Now().Add(1000 * time.Hour) }
	if restored, err := later.Restore(ctx, 0); !restored || err != nil || !running(f, "web") {
		t.Fatalf("Restore with no age limit = %v, %v", restored, err)
	}
	// An engine without a record keeps none and restores none.
	plain := NewEngine(newFake(), nil)
	defer plain.Close()
	if restored, err := plain.Restore(ctx, 0); restored || err != nil {
		t.Fatalf("Restore without WithRecord = %v, %v", restored, err)
	}
}

// The record holds the workload_secret values, in a file only the agent's
// user reads: a container that uses one comes back with it. RemoveRecord (an
// agent with restoring turned off) leaves no copy, temp files included.
func TestRecordKeepsSecretValues(t *testing.T) {
	f := newFake()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "record.json")
	prev, _ := recordedEngine(t, f, path)
	if err := applySettled(ctx, prev, []Spec{withSecret("s3cret", "t1")}); err != nil {
		t.Fatal(err)
	}
	prev.Close()
	old := f.byName("web").Id
	f.reboot()

	e, log := recordedEngine(t, f, path)
	if restored, err := e.Restore(ctx, time.Hour); !restored || err != nil {
		t.Fatalf("Restore = %v, %v", restored, err)
	}
	c := f.byName("web")
	if c == nil || c.Id == old || c.State != criapi.ContainerState_CONTAINER_RUNNING {
		t.Fatalf("the container with a secret did not come back: %+v", c)
	}
	if env := envMap(f.envs[c.Id]); env["API_KEY"] != "s3cret" {
		t.Fatalf("restored env = %v", env)
	}
	if strings.Contains(log.String(), "s3cret") {
		t.Fatalf("the log holds the secret value:\n%s", log)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("record: %v, %v (want mode 0600)", fi, err)
	}

	tmp := filepath.Join(filepath.Dir(path), ".record.json.tmp-123")
	if err := os.WriteFile(tmp, []byte("s3cret"), 0o600); err != nil {
		t.Fatal(err)
	}
	RemoveRecord(path, slog.New(slog.DiscardHandler))
	for _, p := range []string{path, tmp} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("%s is still there after RemoveRecord (%v)", p, err)
		}
	}
	RemoveRecord(path, slog.New(slog.DiscardHandler)) // nothing to remove is fine
}

// ConfirmRecord moves the stamp only for the connection whose push is the
// desired set, and neither it nor Restore extends a restored record's life.
func TestConfirmRecordStamps(t *testing.T) {
	f := newFake()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "record.json")
	t0 := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	now := t0
	e, _ := recordedEngine(t, f, path)
	e.now = func() time.Time { return now }
	e.ConfirmRecord(0)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("ConfirmRecord before any Apply wrote a record (%v)", err)
	}
	if err := e.ApplyAt(ctx, PushOrder{Conn: 2, Gen: 5}, []Spec{nginx()}); err != nil {
		t.Fatal(err)
	}
	e.pullWG.Wait() // the pull reads the clock too
	now = t0.Add(time.Hour)
	e.ConfirmRecord(1) // a connection that is over
	if got := readRecordFile(t, path).SavedAt; !got.Equal(t0) {
		t.Fatalf("saved_at moved by another connection: %s", got)
	}
	e.ConfirmRecord(2)
	if got := readRecordFile(t, path).SavedAt; !got.Equal(now) {
		t.Fatalf("saved_at = %s, want %s", got, now)
	}
	e.Close()

	stamp := now
	now = now.Add(time.Hour)
	r, _ := recordedEngine(t, f, path)
	r.now = func() time.Time { return now }
	if restored, err := r.Restore(ctx, 2*time.Hour); !restored || err != nil {
		t.Fatalf("Restore = %v, %v", restored, err)
	}
	r.ConfirmRecord(0)
	if got := readRecordFile(t, path).SavedAt; !got.Equal(stamp) {
		t.Fatalf("a restore moved saved_at: %s, want %s", got, stamp)
	}
}

// fullSpec is a Spec with every field set (a field of a kind it cannot fill
// fails the test, so a new field is not left out silently).
func fullSpec(t *testing.T) Spec {
	t.Helper()
	s := Spec{
		Name: "full", Image: "full:1", Restart: "always", Network: NetworkPod,
		Command: []string{"/bin/run"}, Args: []string{"-v"}, Env: []string{"A=b"}, Mounts: []string{"/host:/ctr"},
		Ports: []string{"tcp:8080"}, Volumes: []string{"data:/data"}, Devices: []string{"vendor.example/class=name"},
		Capabilities: []string{"IPC_LOCK"}, EnvFiles: []string{"TOKEN=data/token"}, StopTimeout: 7,
		LocalPorts: []string{"tcp:9000:9001"}, Egress: []string{"tcp:203.0.113.0/24:443"}, PeerPorts: []string{"tcp:8081:web"},
		CPULimitMillicores: 500, MemoryLimitBytes: 64 << 20,
		SecretEnv: []string{"API_KEY=api"}, Secrets: map[string]Secret{"api": {Value: "v", Tag: "t"},
			"regcred": {Value: `{"auths":{"docker.io":{"username":"u","password":"p"}}}`, Tag: "r"}},
		UpdateDeadline: 60, Revision: 3, Seccomp: SeccompUnconfined, Unfiltered: true,
		SecretFiles: []string{"/run/secrets/api=api"}, UserNamespace: UserNamespaceHost,
		RunAs: "1000:1000", NoNewPrivs: NoNewPrivsOff, ReadonlyRootfs: true, IdentityDir: "/run/kscale",
		DNS: []string{"198.51.100.53"}, ImagePullSecret: "regcred", EgressMaxAge: 60,
		PeerGroupPorts: []string{"tcp:8082:group:workers"}, PeerGroupMembers: []string{"workers:w1"}, PidsLimit: 512,
		RuntimeHandler: "runsc", ApparmorProfile: "kscale-nested", DiskLimitBytes: 1 << 30, DiskLimitAction: DiskActionStop,
	}
	v := reflect.ValueOf(s)
	for i := 0; i < v.NumField(); i++ {
		if v.Field(i).IsZero() {
			t.Fatalf("fullSpec leaves Spec.%s unset: set it here, so the record is known to carry it", v.Type().Field(i).Name)
		}
	}
	return s
}

// Every Spec field survives the record, and the restored spec hashes as the
// pushed one (a different hash would recreate a running container).
func TestRecordCarriesEverySpecField(t *testing.T) {
	f := newFake()
	path := filepath.Join(t.TempDir(), "record.json")
	e, _ := recordedEngine(t, f, path)
	want := fullSpec(t)
	_ = e.Apply(context.Background(), []Spec{want}) // the spec's host mount fails the converge; the set is recorded all the same
	rec, err := readRecord(path, time.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.Containers) != 1 || !reflect.DeepEqual(rec.Containers[0], want) {
		t.Fatalf("record = %+v\nwant %+v", rec.Containers, want)
	}
	if specHash(rec.Containers[0]) != specHash(want) {
		t.Fatal("the recorded spec hashes differently")
	}
	// A spec with nothing optional set hashes the same too (nil and empty lists).
	bare := Spec{Name: "bare", Image: "bare:1", Command: []string{}, Env: []string{}}
	_ = e.Apply(context.Background(), []Spec{bare})
	if rec, err = readRecord(path, time.Now(), time.Hour); err != nil {
		t.Fatal(err)
	}
	if specHash(rec.Containers[0]) != specHash(bare) {
		t.Fatal("the recorded bare spec hashes differently")
	}
}

// When the record cannot be written, the older one is deleted: restoring it
// would put an older set over the containers that run. The push itself
// succeeds.
func TestFailedRecordWriteRemovesOlderRecord(t *testing.T) {
	f := newFake()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "record.json")
	prev, log := recordedEngine(t, f, path)
	if err := applySettled(ctx, prev, []Spec{nginx(), api()}); err != nil {
		t.Fatal(err)
	}
	write := writeRecordFile
	writeRecordFile = func(string, []byte, os.FileMode) error { return errors.New("no space left on device") }
	err := applySettled(ctx, prev, []Spec{nginx()})
	writeRecordFile = write
	if err != nil {
		t.Fatalf("Apply with a failing record write: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("the older record is still there (%v)", err)
	}
	if !strings.Contains(log.String(), "restore record write") {
		t.Fatalf("the failed write is not logged:\n%s", log)
	}
	prev.Close()

	e, _ := recordedEngine(t, f, path)
	if restored, err := e.Restore(ctx, time.Hour); restored || err != nil {
		t.Fatalf("Restore = %v, %v", restored, err)
	}
	if !running(f, "web") || f.byName("api") != nil {
		t.Fatal("the running set changed")
	}
}

// WithRecord removes the temp files of a write an earlier process died in.
func TestWithRecordRemovesTempFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "record.json")
	tmp := filepath.Join(filepath.Dir(path), ".record.json.tmp-9")
	if err := os.WriteFile(tmp, []byte("s3cret"), 0o600); err != nil {
		t.Fatal(err)
	}
	recordedEngine(t, newFake(), path)
	if _, err := os.Stat(tmp); !os.IsNotExist(err) {
		t.Fatalf("temp file still there (%v)", err)
	}
}

// A failed write of the set the record already holds (a confirm, or an Apply
// that changed nothing) leaves the record: it is still what the node runs,
// with its older stamp, and a restart restores it.
func TestFailedRecordWriteKeepsRecordOfSameSet(t *testing.T) {
	f := newFake()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "record.json")
	t0 := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	now := t0
	prev, log := recordedEngine(t, f, path)
	prev.now = func() time.Time { return now }
	if err := applySettled(ctx, prev, []Spec{withSecret("s3cret", "t1"), api()}); err != nil {
		t.Fatal(err)
	}
	prev.pullWG.Wait()
	now = t0.Add(time.Hour)
	write := writeRecordFile
	writeRecordFile = func(string, []byte, os.FileMode) error { return errors.New("no space left on device") }
	prev.ConfirmRecord(0)
	err := prev.Apply(ctx, []Spec{api(), withSecret("s3cret", "t1")}) // the same set
	writeRecordFile = write
	if err != nil {
		t.Fatal(err)
	}
	if got := readRecordFile(t, path); !got.SavedAt.Equal(t0) || len(got.Containers) != 2 {
		t.Fatalf("record after failed writes of the same set: saved_at %s, %d containers; want it untouched", got.SavedAt, len(got.Containers))
	}
	if !strings.Contains(log.String(), "keeps its older stamp") {
		t.Fatalf("the failed write is not logged:\n%s", log)
	}
	prev.Close()
	f.reboot()

	e, _ := recordedEngine(t, f, path)
	e.now = func() time.Time { return t0.Add(2 * time.Hour) }
	if restored, err := e.Restore(ctx, 3*time.Hour); !restored || err != nil {
		t.Fatalf("Restore = %v, %v", restored, err)
	}
	if !running(f, "web") || !running(f, "api") {
		t.Fatal("the kept record did not bring the containers back")
	}
}

func recordSynced(t *testing.T, path string) bool {
	t.Helper()
	return readRecordFile(t, path).DatapathSynced
}

// The record says whether the owner's datapath has been synced with its set:
// not from the Apply that brings a set until MarkSynced for that very set,
// and a restored set tells the owner so (RestoredSynced).
func TestRecordDatapathSynced(t *testing.T) {
	f := newFake()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "record.json")
	t0 := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	now := t0
	e, _ := recordedEngine(t, f, path)
	e.now = func() time.Time { return now }
	e.MarkSynced(e.SyncToken())
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("MarkSynced before any Apply wrote a record (%v)", err)
	}
	if err := applySettled(ctx, e, []Spec{nginx(), api()}); err != nil {
		t.Fatal(err)
	}
	if recordSynced(t, path) {
		t.Fatal("synced right after the Apply")
	}
	// A sync that read the set before this one says nothing about this one.
	stale := e.SyncToken()
	if err := applySettled(ctx, e, []Spec{nginx()}); err != nil {
		t.Fatal(err)
	}
	e.MarkSynced(stale)
	if recordSynced(t, path) {
		t.Fatal("a sync of the set before marked this one")
	}
	now = t0.Add(time.Hour)
	e.MarkSynced(e.SyncToken())
	if rec := readRecordFile(t, path); !rec.DatapathSynced || !rec.SavedAt.Equal(t0) {
		t.Fatalf("after MarkSynced: synced %v, saved_at %s; want synced with the stamp unmoved (%s)", rec.DatapathSynced, rec.SavedAt, t0)
	}
	// The same set again stays synced; another one does not.
	if err := applySettled(ctx, e, []Spec{nginx()}); err != nil {
		t.Fatal(err)
	}
	if !recordSynced(t, path) {
		t.Fatal("the same set pushed again lost the mark")
	}
	changed := nginx()
	changed.PeerPorts = []string{"tcp:8080:r2"}
	changed.Network = NetworkPod
	if err := applySettled(ctx, e, []Spec{changed}); err != nil {
		t.Fatal(err)
	}
	if recordSynced(t, path) || e.RestoredSynced() {
		t.Fatal("a changed set is marked synced")
	}
	e.Close()

	// Restored unsynced: the owner must not trust what its datapath holds.
	r1, _ := recordedEngine(t, f, path)
	r1.now = func() time.Time { return now }
	if restored, err := r1.Restore(ctx, 0); !restored || err != nil {
		t.Fatalf("Restore = %v, %v", restored, err)
	}
	if r1.RestoredSynced() {
		t.Fatal("RestoredSynced for a record that was never synced")
	}
	r1.MarkSynced(r1.SyncToken()) // a sync of a restored set does not write the record
	if recordSynced(t, path) {
		t.Fatal("a sync of a restored set marked the record")
	}
	// The control plane's set, synced, then restored by the next process.
	if err := applySettled(ctx, r1, []Spec{changed}); err != nil {
		t.Fatal(err)
	}
	if recordSynced(t, path) {
		t.Fatal("the set that replaced a restored one is marked without a sync")
	}
	r1.MarkSynced(r1.SyncToken())
	r1.Close()
	r2, _ := recordedEngine(t, f, path)
	r2.now = func() time.Time { return now }
	if restored, err := r2.Restore(ctx, 0); !restored || err != nil {
		t.Fatalf("Restore = %v, %v", restored, err)
	}
	if !r2.RestoredSynced() {
		t.Fatal("RestoredSynced false for a synced record")
	}
	if err := applySettled(ctx, r2, []Spec{changed}); err != nil {
		t.Fatal(err)
	}
	if r2.RestoredSynced() {
		t.Fatal("RestoredSynced after the control plane's set arrived")
	}
}

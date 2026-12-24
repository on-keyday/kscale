package desiredstate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	castorage "github.com/on-keyday/kscale/ca/storage"
)

func discardLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// fakeStore is a minimal desiredstate.Store backed by a string→string map.
type fakeStore struct {
	data map[string]string
}

func (f *fakeStore) Snapshot() (json.RawMessage, error) { return json.Marshal(f.data) }
func (f *fakeStore) Restore(raw json.RawMessage) error  { return json.Unmarshal(raw, &f.data) }

func key32() []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = byte(i)
	}
	return k
}

func testKeys() Keys { return Keys{Current: Key{Secret: key32(), Source: "test"}} }

func TestSaveLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "desired.dat")

	src := &fakeStore{data: map[string]string{"acl": "tcp:80", "vip": "192.0.2.1"}}
	m := NewManager(path, testKeys(), discardLogger())
	m.Register("open_port", src)
	if err := m.save(); err != nil {
		t.Fatalf("save: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("file not written: %v", err)
	}

	// A fresh manager + empty store restores the same data.
	dst := &fakeStore{data: map[string]string{}}
	m2 := NewManager(path, testKeys(), discardLogger())
	m2.Register("open_port", dst)
	if err := m2.Load(); err != nil {
		t.Fatalf("load: %v", err)
	}
	if dst.data["acl"] != "tcp:80" || dst.data["vip"] != "192.0.2.1" {
		t.Fatalf("restore mismatch: %+v", dst.data)
	}
}

func TestLoadMissingFileIsNoError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "absent.dat")
	m := NewManager(path, testKeys(), discardLogger())
	m.Register("x", &fakeStore{data: map[string]string{}})
	if err := m.Load(); err != nil {
		t.Fatalf("missing file should not error: %v", err)
	}
	if err := (Keys{}).Check(path); err != nil {
		t.Fatalf("missing file, Check: %v", err)
	}
}

// A desired.dat that is a link to a place that is not there — the mount behind it has not
// happened yet — is not an absent file. Load stops instead of starting the control plane with
// an empty desired state, whose first save would rename a plain file over the link and leave
// what it points at out of reach.
func TestLoadRefusesADanglingLink(t *testing.T) {
	const target = "not-mounted/desired.dat"
	dir := t.TempDir()
	path := filepath.Join(dir, "desired.dat")
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	m := NewManager(path, testKeys(), discardLogger())
	store := &fakeStore{data: map[string]string{"vip": "192.0.2.1"}}
	m.Register("x", store)
	err := m.Load()
	if err == nil {
		t.Fatal("a link to a file that is not there loaded as no desired state")
	}
	t.Logf("%v", err)
	if store.data["vip"] != "192.0.2.1" {
		t.Errorf("the store was changed by a load that failed: %v", store.data)
	}
	wantLink(t, path, target)
}

// A damaged file, or one under a key that is not here: the error says which file.
func TestLoadErrorNamesTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "desired.dat")
	if err := os.WriteFile(path, []byte("KSDESIRE"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := NewManager(path, testKeys(), discardLogger()).Load()
	if !errors.Is(err, ErrDamaged) || !strings.Contains(err.Error(), path) {
		t.Errorf("Load: %v, want ErrDamaged and the path %s", err, path)
	}
}

func TestSaveSkipsUnchanged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "desired.dat")
	src := &fakeStore{data: map[string]string{"a": "1"}}
	m := NewManager(path, testKeys(), discardLogger())
	m.Register("r", src)
	if err := m.save(); err != nil {
		t.Fatalf("save: %v", err)
	}
	fi1, _ := os.Stat(path)

	// No change → save writes nothing (mtime unchanged).
	if err := m.save(); err != nil {
		t.Fatalf("save2: %v", err)
	}
	fi2, _ := os.Stat(path)
	if !fi1.ModTime().Equal(fi2.ModTime()) {
		t.Fatalf("unchanged state should not rewrite the file")
	}

	// Mutate → next save rewrites.
	src.data["b"] = "2"
	if err := m.save(); err != nil {
		t.Fatalf("save3: %v", err)
	}
	if got := loadDecoded(t, path); got["b"] != "2" {
		t.Fatalf("change not persisted: %+v", got)
	}
}

func TestRunFinalSaveOnCancel(t *testing.T) {
	path := filepath.Join(t.TempDir(), "desired.dat")
	src := &fakeStore{data: map[string]string{"k": "v"}}
	m := NewManager(path, testKeys(), discardLogger())
	m.Register("r", src)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { m.Run(ctx, time.Hour); close(done) }()
	cancel()
	<-done

	if got := loadDecoded(t, path); got["k"] != "v" {
		t.Fatalf("final save did not persist: %+v", got)
	}
}

func loadDecoded(t *testing.T, path string) map[string]string {
	t.Helper()
	m := NewManager(path, testKeys(), discardLogger())
	dst := &fakeStore{data: map[string]string{}}
	m.Register("r", dst)
	if path != "" {
		if _, err := os.Stat(path); err == nil {
			if err := m.Load(); err != nil {
				t.Fatalf("reload: %v", err)
			}
		}
	}
	return dst.data
}

// desired.dat is replaced, not rewritten in place: a save that is cut part way (a crash, a
// full disk) leaves the previous version readable. The cut itself is tested where the write
// is, in ca/storage (TestSaveToFileCutWriteKeepsPreviousVersion); here: the file is a new one
// after a save, and what a crash leaves behind (the partial temporary file) does not change
// what Load reads; Load sweeps that leftover away.
func TestSaveReplacesFileAndCrashLeftoverIsSwept(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "desired.dat")
	src := &fakeStore{data: map[string]string{"a": "1"}}
	m := NewManager(path, testKeys(), discardLogger())
	m.Register("r", src)
	if err := m.save(); err != nil {
		t.Fatalf("save: %v", err)
	}
	fi1, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	src.data["a"] = "2"
	if err := m.save(); err != nil {
		t.Fatalf("save2: %v", err)
	}
	fi2, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(fi1, fi2) {
		t.Fatal("desired.dat was rewritten in place; a cut write would leave it unreadable")
	}

	// A crash in the middle of the next save leaves its temporary file, cut short.
	if err := os.WriteFile(filepath.Join(dir, ".desired.dat.tmp-123"), []byte("cut"), 0o600); err != nil {
		t.Fatal(err)
	}
	dst := &fakeStore{data: map[string]string{}}
	m2 := NewManager(path, testKeys(), discardLogger())
	m2.Register("r", dst)
	if err := m2.Load(); err != nil {
		t.Fatalf("load: %v", err)
	}
	if dst.data["a"] != "2" {
		t.Fatalf("load after a cut save: got %+v, want the previous version", dst.data)
	}
	if _, err := os.Stat(filepath.Join(dir, ".desired.dat.tmp-123")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the load kept the crash leftover: stat: %v", err)
	}
}

// The same resource as two versions of the control plane store it: the newer one
// added a field (Egress) and a list of objects (Ports) whose elements gained a field.
type newContainer struct {
	Image  string    `json:"image"`
	Egress string    `json:"egress,omitempty"`
	Ports  []newPort `json:"ports,omitempty"`
}
type newPort struct {
	Port  int    `json:"port"`
	Proto string `json:"proto,omitempty"`
}
type oldContainer struct {
	Image string    `json:"image"`
	Ports []oldPort `json:"ports,omitempty"`
}
type oldPort struct {
	Port int `json:"port"`
}

type mapStore[T any] struct{ data map[string]T }

func (s *mapStore[T]) Snapshot() (json.RawMessage, error) { return json.Marshal(s.data) }
func (s *mapStore[T]) Restore(raw json.RawMessage) error  { return json.Unmarshal(raw, &s.data) }

type newVersion struct {
	m          *Manager
	container  *mapStore[newContainer]
	openPort   *fakeStore
	netService *fakeStore // a resource only the newer version has
}

func newerCP(path string) *newVersion {
	v := &newVersion{
		m:          NewManager(path, testKeys(), discardLogger()),
		container:  &mapStore[newContainer]{data: map[string]newContainer{}},
		openPort:   &fakeStore{data: map[string]string{}},
		netService: &fakeStore{data: map[string]string{}},
	}
	v.m.Register("container", v.container)
	v.m.Register("open_port", v.openPort)
	v.m.Register("net_service", v.netService)
	return v
}

type oldVersion struct {
	m         *Manager
	container *mapStore[oldContainer]
	openPort  *fakeStore
}

func olderCP(path string) *oldVersion {
	v := &oldVersion{
		m:         NewManager(path, testKeys(), discardLogger()),
		container: &mapStore[oldContainer]{data: map[string]oldContainer{}},
		openPort:  &fakeStore{data: map[string]string{}},
	}
	v.m.Register("container", v.container)
	v.m.Register("open_port", v.openPort)
	return v
}

// Upgrade → rollback → upgrade: an older control plane that changes the desired state
// keeps what it does not know (a resource, a field of an entry), and the newer one finds
// it again. What the older one changed wins where it changed something.
func TestRollbackKeepsUnknownResourcesAndFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "desired.dat")

	nv := newerCP(path)
	nv.container.data = map[string]newContainer{
		"web":     {Image: "web:1", Egress: "deny", Ports: []newPort{{80, "tcp"}, {443, "tcp"}}},
		"db":      {Image: "db:1", Egress: "allow"},
		"gone":    {Image: "gone:1", Egress: "deny"},
		"repaved": {Image: "repaved:1", Ports: []newPort{{53, "udp"}}},
	}
	nv.openPort.data = map[string]string{"p1": "tcp:80"}
	nv.netService.data = map[string]string{"svc": "web:80"}
	if err := nv.m.save(); err != nil {
		t.Fatal(err)
	}

	// Rolled back: the older control plane loads it and changes a little of everything.
	ov := olderCP(path)
	if err := ov.m.Load(); err != nil {
		t.Fatal(err)
	}
	if got := ov.container.data["web"]; got.Image != "web:1" || len(got.Ports) != 2 {
		t.Fatalf("older CP restored web = %+v", got)
	}
	ov.openPort.data["p2"] = "udp:53"                                                               // another store changed
	ov.container.data["db"] = oldContainer{Image: "db:2"}                                           // an entry replaced
	delete(ov.container.data, "gone")                                                               // an entry deleted
	ov.container.data["fresh"] = oldContainer{Image: "fresh:1"}                                     // an entry created
	ov.container.data["repaved"] = oldContainer{Image: "repaved:1", Ports: []oldPort{{53}, {5353}}} // a list changed
	if err := ov.m.save(); err != nil {
		t.Fatal(err)
	}
	// Later, in the same process: the deleted entry is created again, and the changed
	// list is changed back. Neither gets back what the earlier write dropped.
	ov.container.data["gone"] = oldContainer{Image: "gone:2"}
	ov.container.data["repaved"] = oldContainer{Image: "repaved:1", Ports: []oldPort{{53}}}
	if err := ov.m.save(); err != nil {
		t.Fatal(err)
	}

	// The older control plane restarts once more while rolled back, and changes again.
	ov2 := olderCP(path)
	if err := ov2.m.Load(); err != nil {
		t.Fatal(err)
	}
	ov2.openPort.data["p3"] = "tcp:22"
	if err := ov2.m.save(); err != nil {
		t.Fatal(err)
	}

	// Upgraded again.
	nv2 := newerCP(path)
	if err := nv2.m.Load(); err != nil {
		t.Fatal(err)
	}
	if got := nv2.netService.data; got["svc"] != "web:80" || len(got) != 1 {
		t.Errorf("net_service (unknown to the older CP) = %+v, want it kept", got)
	}
	if got := nv2.openPort.data; got["p1"] != "tcp:80" || got["p2"] != "udp:53" || got["p3"] != "tcp:22" {
		t.Errorf("open_port = %+v, want the older CP's changes", got)
	}
	c := nv2.container.data
	if got := c["web"]; got.Image != "web:1" || got.Egress != "deny" ||
		len(got.Ports) != 2 || got.Ports[0] != (newPort{80, "tcp"}) || got.Ports[1] != (newPort{443, "tcp"}) {
		t.Errorf("web (untouched) = %+v, want it as the newer CP wrote it", got)
	}
	if got := c["db"]; got.Image != "db:2" || got.Egress != "allow" {
		t.Errorf("db (replaced by the older CP) = %+v, want its image and the egress it did not know", got)
	}
	if got := c["gone"]; got.Image != "gone:2" || got.Egress != "" {
		t.Errorf("gone (deleted, then created again by the older CP) = %+v, want no egress", got)
	}
	if got := c["fresh"]; got.Image != "fresh:1" || got.Egress != "" {
		t.Errorf("fresh (created by the older CP) = %+v", got)
	}
	// A list the older CP changed is its own: the unknown proto inside it is lost, also
	// after the list was changed back.
	if got := c["repaved"]; len(got.Ports) != 1 || got.Ports[0] != (newPort{53, ""}) {
		t.Errorf("repaved = %+v", got)
	}
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A file holding nothing the control plane does not know: Load then save writes
// nothing, as before — for a file this version wrote and for one written before the
// format marker.
func TestLoadThenSaveWritesNothingWithoutUnknowns(t *testing.T) {
	for _, c := range []struct {
		name  string
		write func(t *testing.T, path string)
	}{
		{"written by this version", func(t *testing.T, path string) {
			nv := newerCP(path)
			nv.container.data = map[string]newContainer{"web": {Image: "web:1", Egress: "deny", Ports: []newPort{{80, "tcp"}}}}
			nv.openPort.data = map[string]string{"p1": "tcp:80"}
			if err := nv.m.save(); err != nil {
				t.Fatal(err)
			}
		}},
		{"written before the format marker", func(t *testing.T, path string) {
			plain := `{"container":{"web":{"image":"web:1","egress":"deny"}},"net_service":{},"open_port":{"p1":"tcp:80"}}`
			if err := writeFile(path, []byte(plain), key32()); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "desired.dat")
			c.write(t, path)
			before := readFile(t, path)
			nv := newerCP(path)
			if err := nv.m.Load(); err != nil {
				t.Fatal(err)
			}
			if len(nv.m.carry) != 0 || len(nv.m.unknownResources) != 0 {
				t.Fatalf("found unknowns in a file without any: %v %v", nv.m.carry, nv.m.unknownResources)
			}
			if err := nv.m.save(); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(before, readFile(t, path)) {
				t.Fatal("Load then save rewrote a file without changes")
			}
		})
	}
}

// What this version writes for a state without unknowns is the plain snapshot of its
// stores and the format marker, nothing else.
func TestSnapshotFormWithoutUnknowns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "desired.dat")
	nv := newerCP(path)
	nv.container.data = map[string]newContainer{"web": {Image: "web:1", Ports: []newPort{{80, "tcp"}}}}
	if err := nv.m.save(); err != nil {
		t.Fatal(err)
	}
	nv2 := newerCP(path)
	if err := nv2.m.Load(); err != nil {
		t.Fatal(err)
	}
	got, err := nv2.m.snapshot()
	if err != nil {
		t.Fatal(err)
	}
	want := `{"$format":1,"container":{"web":{"image":"web:1","ports":[{"port":80,"proto":"tcp"}]}},"net_service":{},"open_port":{}}`
	if string(got) != want {
		t.Fatalf("snapshot\n got %s\nwant %s", got, want)
	}
}

// A file in a format newer than this binary reads (a change an older binary would
// misread): Load fails naming the formats, restores nothing, and the file stays as it is.
func TestLoadRefusesNewerFormat(t *testing.T) {
	path := filepath.Join(t.TempDir(), "desired.dat")
	plain := fmt.Sprintf(`{"$format":%d,"open_port":{"p1":"tcp:80"}}`, FormatVersion+1)
	if err := writeFile(path, []byte(plain), key32()); err != nil {
		t.Fatal(err)
	}
	before := readFile(t, path)
	ov := olderCP(path)
	err := ov.m.Load()
	if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("format %d", FormatVersion+1)) {
		t.Fatalf("Load = %v, want an error naming the format", err)
	}
	if len(ov.openPort.data) != 0 {
		t.Fatalf("restored %+v from a file it refused", ov.openPort.data)
	}
	if !bytes.Equal(before, readFile(t, path)) {
		t.Fatal("refused file was changed")
	}
}

func TestMerge(t *testing.T) {
	for _, c := range []struct {
		name, l, s0, s, want string
		lost                 []string
	}{
		{"unchanged, nothing unknown", `{"a":1}`, `{"a":1}`, `{"a":1}`, `{"a":1}`, nil},
		{"unknown member kept", `{"a":1,"x":2}`, `{"a":1}`, `{"a":3}`, `{"a":3,"x":2}`, nil},
		{"member removed stays removed", `{"a":1,"b":2}`, `{"a":1,"b":2}`, `{"a":1}`, `{"a":1}`, nil},
		{"member added", `{"a":1}`, `{"a":1}`, `{"a":1,"b":2}`, `{"a":1,"b":2}`, nil},
		{"nested object", `{"e":{"a":1,"x":{"y":1}}}`, `{"e":{"a":1}}`, `{"e":{"a":2}}`, `{"e":{"a":2,"x":{"y":1}}}`, nil},
		{"entry deleted drops its unknowns", `{"e":{"a":1,"x":1}}`, `{"e":{"a":1}}`, `{}`, `{}`, nil},
		{"unchanged array merged by element", `[{"a":1,"x":1},{"a":2}]`, `[{"a":1},{"a":2}]`, `[{"a":1},{"a":2}]`, `[{"a":1,"x":1},{"a":2}]`, nil},
		{"changed array is s", `[{"a":1,"x":1}]`, `[{"a":1}]`, `[{"a":1},{"a":2}]`, `[{"a":1},{"a":2}]`, []string{"r"}},
		{"changed array without unknowns", `[1]`, `[1]`, `[2]`, `[2]`, nil},
		{"kind changed by Restore", `["v"]`, `{"v":false}`, `{"v":false}`, `{"v":false}`, nil},
		{"scalar normalized by Restore", `{"rev":0}`, `{"rev":5}`, `{"rev":5}`, `{"rev":5}`, nil},
	} {
		var lost []string
		got, _, err := merge(json.RawMessage(c.l), json.RawMessage(c.s0), json.RawMessage(c.s), "r", &lost)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if string(got) != c.want || !slices.Equal(lost, c.lost) {
			t.Errorf("%s: got %s lost %v, want %s lost %v", c.name, got, lost, c.want, c.lost)
		}
	}
}

// lockedStore is a fakeStore safe to change while Run snapshots it.
type lockedStore struct {
	mu   sync.Mutex
	data map[string]string
}

func (s *lockedStore) Snapshot() (json.RawMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return json.Marshal(s.data)
}

func (s *lockedStore) Restore(raw json.RawMessage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return json.Unmarshal(raw, &s.data)
}

func (s *lockedStore) set(k, v string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data[k] = v
}

// recv waits for a value from ch, failing the test instead of hanging.
func recv[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(10 * time.Second):
		t.Fatal("timed out")
		panic("unreachable")
	}
}

// runManager starts Run with a ticker that never fires during a test, so only Flush
// causes saves, and stops it at the end of the test.
func runManager(t *testing.T, m *Manager) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { m.Run(ctx, time.Hour); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
}

// flushWithin is Flush bounded in time, so a Flush that never returns fails the test.
func flushWithin(t *testing.T, m *Manager) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := m.Flush(ctx)
	if errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("Flush did not return")
	}
	return err
}

// After Flush returns, the change is in the file: a control plane that starts from it
// (a crash right after the reply) finds it.
func TestFlushPersistsChangeBeforeReturning(t *testing.T) {
	path := filepath.Join(t.TempDir(), "desired.dat")
	src := &lockedStore{data: map[string]string{}}
	m := NewManager(path, testKeys(), discardLogger())
	m.Register("r", src)
	runManager(t, m)

	for i := range 3 {
		v := fmt.Sprint(i)
		src.set("k", v)
		if err := flushWithin(t, m); err != nil {
			t.Fatalf("Flush %d: %v", i, err)
		}
		// Read by a new Manager while the first one still runs: what a restart sees.
		if got := loadDecoded(t, path); got["k"] != v {
			t.Fatalf("after Flush %d the file holds %+v, want k=%s", i, got, v)
		}
	}
}

// Flush calls that wait together share one write. The first save is held in the
// write; meanwhile n more changes each call Flush. All n are covered by one more write,
// and each sees its own change in the file.
func TestConcurrentFlushesShareWrites(t *testing.T) {
	const n = 16
	path := filepath.Join(t.TempDir(), "desired.dat")
	src := &lockedStore{data: map[string]string{}}
	m := NewManager(path, testKeys(), discardLogger())
	m.Register("r", src)

	var mu sync.Mutex
	writes := 0
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	// Once, and also from a cleanup: a failure below the hold must not leave the write
	// held, or the cleanup that waits for Run to return waits until `go test -timeout`.
	var released sync.Once
	letWriteFinish := func() { released.Do(func() { close(release) }) }
	m.writeFile = func(path string, data, key []byte) error {
		mu.Lock()
		writes++
		first := writes == 1
		mu.Unlock()
		if first {
			entered <- struct{}{}
			<-release
		}
		return writeFile(path, data, key)
	}
	runManager(t, m)
	t.Cleanup(letWriteFinish)

	src.set("first", "1")
	firstErr := make(chan error, 1)
	go func() { firstErr <- m.Flush(context.Background()) }()
	recv(t, entered) // the first save is writing; changes from here on are not in it

	errs := make(chan error, n)
	for i := range n {
		go func() {
			src.set(fmt.Sprint("k", i), "v")
			errs <- m.Flush(context.Background())
		}()
	}
	// Wait until every one of them waits for a save.
	for deadline := time.Now().Add(10 * time.Second); ; {
		m.flushMu.Lock()
		waiting := len(m.pending)
		m.flushMu.Unlock()
		if waiting == n {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d of %d Flush calls waiting", waiting, n)
		}
		time.Sleep(time.Millisecond)
	}
	letWriteFinish()

	if err := recv(t, firstErr); err != nil {
		t.Fatalf("first Flush: %v", err)
	}
	for range n {
		if err := recv(t, errs); err != nil {
			t.Fatalf("Flush: %v", err)
		}
	}
	mu.Lock()
	got := writes
	mu.Unlock()
	if got != 2 {
		t.Fatalf("%d writes for 1+%d Flush calls, want 2 (the held one and one shared by the rest)", got, n)
	}
	data := loadDecoded(t, path)
	for i := range n {
		if data[fmt.Sprint("k", i)] != "v" {
			t.Fatalf("k%d missing from the file after its Flush returned: %+v", i, data)
		}
	}
}

// A save that fails is reported to every Flush it covered; the change is not reported
// as on disk.
func TestFlushReturnsSaveError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "no-such-dir", "desired.dat")
	src := &lockedStore{data: map[string]string{}}
	m := NewManager(path, testKeys(), discardLogger())
	m.Register("r", src)
	runManager(t, m)

	src.set("k", "v")
	err := flushWithin(t, m)
	if err == nil || !strings.Contains(err.Error(), "save desired state") {
		t.Fatalf("Flush to an unwritable path = %v, want the save error", err)
	}
	// The same unchanged state is still not on disk: a second Flush tries again and
	// fails again, rather than taking the unwritten state as saved.
	if err := flushWithin(t, m); err == nil {
		t.Fatal("second Flush succeeded though nothing could be written")
	}
}

// Flush gives up when its ctx ends: already cancelled, or ended while the save it
// waits for is still writing.
func TestFlushHonorsContext(t *testing.T) {
	path := filepath.Join(t.TempDir(), "desired.dat")
	src := &lockedStore{data: map[string]string{}}
	m := NewManager(path, testKeys(), discardLogger())
	m.Register("r", src)
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	m.writeFile = func(path string, data, key []byte) error {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		return writeFile(path, data, key)
	}
	runManager(t, m)
	t.Cleanup(func() { close(release) })

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := m.Flush(cancelled); !errors.Is(err, context.Canceled) {
		t.Fatalf("Flush with a cancelled ctx = %v, want context.Canceled", err)
	}

	src.set("k", "v")
	ctx, cancel2 := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel2()
	res := make(chan error, 1)
	go func() { res <- m.Flush(ctx) }()
	recv(t, entered)
	if err := recv(t, res); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Flush whose ctx ended during the save = %v, want context.DeadlineExceeded", err)
	}
}

// Once Run has stopped (after its final save), Flush fails at once: no save is left
// that could cover the change.
func TestFlushAfterRunStopped(t *testing.T) {
	path := filepath.Join(t.TempDir(), "desired.dat")
	m := NewManager(path, testKeys(), discardLogger())
	m.Register("r", &lockedStore{data: map[string]string{}})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { m.Run(ctx, time.Hour); close(done) }()
	cancel()
	recv(t, done)
	if err := m.Flush(context.Background()); !errors.Is(err, ErrStopped) {
		t.Fatalf("Flush after Run = %v, want ErrStopped", err)
	}
}

// Flush called before Run starts waits for it, and is then covered.
func TestFlushBeforeRunWaits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "desired.dat")
	src := &lockedStore{data: map[string]string{"k": "v"}}
	m := NewManager(path, testKeys(), discardLogger())
	m.Register("r", src)
	res := make(chan error, 1)
	go func() { res <- m.Flush(context.Background()) }()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
		m.flushMu.Lock()
		waiting := len(m.pending)
		m.flushMu.Unlock()
		if waiting == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Flush did not wait")
		}
	}
	runManager(t, m)
	if err := recv(t, res); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	if got := loadDecoded(t, path); got["k"] != "v" {
		t.Fatalf("file holds %+v", got)
	}
}

// A save that panics still answers the Flush calls it had taken, and Flush calls
// after it fail at once instead of waiting for a Run that has ended.
func TestFlushAnsweredWhenSavePanics(t *testing.T) {
	path := filepath.Join(t.TempDir(), "desired.dat")
	m := NewManager(path, testKeys(), discardLogger())
	m.Register("r", &lockedStore{data: map[string]string{"k": "v"}})
	m.writeFile = func(string, []byte, []byte) error { panic("boom") }
	go func() {
		defer func() { _ = recover() }() // as safe.Go does
		m.Run(context.Background(), time.Hour)
	}()
	if err := flushWithin(t, m); !errors.Is(err, errSavePanicked) {
		t.Fatalf("Flush whose save panicked = %v, want errSavePanicked", err)
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
		err := flushWithin(t, m)
		if errors.Is(err, ErrStopped) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Flush after the panic = %v, want ErrStopped", err)
		}
	}
}

// A write can replace the file and still fail (the directory sync after the rename).
// The state is then changed back to what was last saved without error: Flush must
// write it, not take the file as already holding it.
func TestFlushAfterWriteFailedPartWay(t *testing.T) {
	path := filepath.Join(t.TempDir(), "desired.dat")
	src := &lockedStore{data: map[string]string{"k": "a"}}
	m := NewManager(path, testKeys(), discardLogger())
	m.Register("r", src)
	var failAfterWrite atomic.Bool
	m.writeFile = func(path string, data, key []byte) error {
		if err := writeFile(path, data, key); err != nil {
			return err
		}
		if failAfterWrite.Load() {
			return errors.New("sync directory: input/output error")
		}
		return nil
	}
	runManager(t, m)

	if err := flushWithin(t, m); err != nil {
		t.Fatal(err)
	}
	failAfterWrite.Store(true)
	src.set("k", "b")
	if err := flushWithin(t, m); err == nil {
		t.Fatal("Flush succeeded though the write failed")
	}
	failAfterWrite.Store(false)
	src.set("k", "a")
	if err := flushWithin(t, m); err != nil {
		t.Fatal(err)
	}
	if got := loadDecoded(t, path); got["k"] != "a" {
		t.Fatalf("after Flush the file holds %+v, want k=a", got)
	}
}

// The desired state save is strict about the real castorage write: a directory fsync that
// fails after the rename is an error to the Flush whose save hit it. Flush promises the
// change is on disk (the package doc, "When a change is on disk"); a save that ignored the
// failure would report a change as done that the next power loss may silently undo, since
// only the rename's durability is in question.
func TestFlushReportsDirSyncFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "desired.dat")
	src := &lockedStore{data: map[string]string{"k": "v"}}
	m := NewManager(path, testKeys(), discardLogger()) // writeFile is the real one
	m.Register("r", src)
	runManager(t, m)

	prev := castorage.SetSyncDirForTest(func(d *os.File) error { return errors.New("sync directory: input/output error") })
	err := flushWithin(t, m)
	castorage.SetSyncDirForTest(prev)
	if !errors.Is(err, castorage.ErrDirSyncAfterRename) {
		t.Fatalf("Flush whose save could not sync the directory = %v, want the failed directory sync reported", err)
	}
	// Nothing that save wrote may be taken as on disk: with the disk usable again the same
	// unchanged state is written, not skipped as "already saved".
	if err := flushWithin(t, m); err != nil {
		t.Fatalf("Flush after the failed one = %v", err)
	}
	if got := loadDecoded(t, path); got["k"] != "v" {
		t.Fatalf("file holds %+v, want k=v", got)
	}
}

// Snapshot may run beside Run's saves, also while both update what is kept of a newer
// version's fields. Fails under -race without snapMu.
func TestSnapshotBesideSaves(t *testing.T) {
	path := filepath.Join(t.TempDir(), "desired.dat")
	nv := newerCP(path)
	nv.container.data = map[string]newContainer{"web": {Image: "web:1", Egress: "deny"}}
	if err := nv.m.save(); err != nil {
		t.Fatal(err)
	}
	ov := olderCP(path)
	if err := ov.m.Load(); err != nil {
		t.Fatal(err)
	}
	ov.container.data["db"] = oldContainer{Image: "db:1"} // both find the change to merge
	done := make(chan error)
	go func() { done <- ov.m.save() }()
	snap, err := ov.m.Snapshot()
	if err := errors.Join(err, <-done); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(snap, []byte(`"egress":"deny"`)) {
		t.Errorf("the newer version's field is not in the snapshot: %s", snap)
	}
}

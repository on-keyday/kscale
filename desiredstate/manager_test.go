package desiredstate

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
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

func TestSaveLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "desired.dat")

	src := &fakeStore{data: map[string]string{"acl": "tcp:80", "vip": "192.0.2.1"}}
	m := NewManager(path, key32(), discardLogger())
	m.Register("open_port", src)
	if err := m.save(); err != nil {
		t.Fatalf("save: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("file not written: %v", err)
	}

	// A fresh manager + empty store restores the same data.
	dst := &fakeStore{data: map[string]string{}}
	m2 := NewManager(path, key32(), discardLogger())
	m2.Register("open_port", dst)
	if err := m2.Load(); err != nil {
		t.Fatalf("load: %v", err)
	}
	if dst.data["acl"] != "tcp:80" || dst.data["vip"] != "192.0.2.1" {
		t.Fatalf("restore mismatch: %+v", dst.data)
	}
}

func TestLoadMissingFileIsNoError(t *testing.T) {
	m := NewManager(filepath.Join(t.TempDir(), "absent.dat"), key32(), discardLogger())
	m.Register("x", &fakeStore{data: map[string]string{}})
	if err := m.Load(); err != nil {
		t.Fatalf("missing file should not error: %v", err)
	}
}

func TestSaveSkipsUnchanged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "desired.dat")
	src := &fakeStore{data: map[string]string{"a": "1"}}
	m := NewManager(path, key32(), discardLogger())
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
	m := NewManager(path, key32(), discardLogger())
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
	m := NewManager(path, key32(), discardLogger())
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
// what Load reads.
func TestSaveReplacesFileAndCrashLeftoverIsIgnored(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "desired.dat")
	src := &fakeStore{data: map[string]string{"a": "1"}}
	m := NewManager(path, key32(), discardLogger())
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
	m2 := NewManager(path, key32(), discardLogger())
	m2.Register("r", dst)
	if err := m2.Load(); err != nil {
		t.Fatalf("load: %v", err)
	}
	if dst.data["a"] != "2" {
		t.Fatalf("load after a cut save: got %+v, want the previous version", dst.data)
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
		m:          NewManager(path, key32(), discardLogger()),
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
		m:         NewManager(path, key32(), discardLogger()),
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
			if err := castorage.SaveAESEncryptedDataToFile(path, []byte(plain), key32()); err != nil {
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
	if err := castorage.SaveAESEncryptedDataToFile(path, []byte(plain), key32()); err != nil {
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

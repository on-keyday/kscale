package workload

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
	"github.com/prometheus/client_golang/prometheus"
)

type diskBed struct {
	t     *testing.T
	f     *usageFake
	e     *Engine
	m     *DiskMeter
	clock time.Time
}

func newDiskBed(t *testing.T) *diskBed {
	b := &diskBed{t: t, clock: time.Unix(1_700_000_000, 0)}
	b.f = &usageFake{fakeRuntime: newFake(), stats: map[string]*criapi.ContainerStats{}, pids: map[string]int{}}
	b.f.images["web:1"] = true
	b.e = NewEngine(b.f, nil, WithVolumeRoot(filepath.Join(t.TempDir(), "volumes")))
	b.e.now = func() time.Time { return b.clock }
	t.Cleanup(b.e.Close)
	b.m = NewDiskMeter(b.e, b.f, time.Minute, nil)
	return b
}

func (b *diskBed) apply(limit uint64, volumes ...string) {
	b.t.Helper()
	if err := b.e.Apply(context.Background(), []Spec{{Name: "web", Image: "web:1", Restart: "always", Volumes: volumes, DiskLimitBytes: limit}}); err != nil {
		b.t.Fatal(err)
	}
}

func (b *diskBed) layer(bytes uint64) {
	id := b.f.byName("web").Id
	b.f.stats[id] = &criapi.ContainerStats{Attributes: &criapi.ContainerAttributes{Id: id},
		WritableLayer: &criapi.FilesystemUsage{Timestamp: b.clock.UnixNano(), UsedBytes: &criapi.UInt64Value{Value: bytes}}}
}

func (b *diskBed) write(volume, file string, bytes int) {
	b.t.Helper()
	path := filepath.Join(b.e.volumeRoot, volume, file)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		b.t.Fatal(err)
	}
	if err := os.WriteFile(path, make([]byte, bytes), 0o644); err != nil {
		b.t.Fatal(err)
	}
}

// measure makes a pass a second later and returns web's status.
func (b *diskBed) measure() Status {
	b.t.Helper()
	b.clock = b.clock.Add(time.Second)
	b.m.Measure(context.Background())
	return b.status()
}

func (b *diskBed) status() Status {
	b.t.Helper()
	list, err := b.e.List(context.Background())
	if err != nil || len(list) != 1 {
		b.t.Fatalf("list = %+v, %v", list, err)
	}
	return list[0]
}

func (b *diskBed) wantProblem(st Status, reason, message string) {
	b.t.Helper()
	if reason == "" {
		if len(st.Problems) != 0 {
			b.t.Fatalf("problems = %+v, want none", st.Problems)
		}
		return
	}
	if len(st.Problems) != 1 || st.Problems[0].Area != AreaDisk || st.Problems[0].Reason != reason || !strings.Contains(st.Problems[0].Message, message) {
		b.t.Fatalf("problems = %+v, want %s %q", st.Problems, reason, message)
	}
}

func TestDiskUseAndLimit(t *testing.T) {
	b := newDiskBed(t)
	b.apply(0, "data:/data", "cfg:/cfg:ro")
	if st := b.status(); !st.Layer.At.IsZero() || st.Layer.Error != "" || len(st.Volumes) != 2 {
		t.Fatalf("before a pass: %+v", st)
	}
	b.write("data", "f", 2*mib)
	b.write("cfg", "f", 4*mib)
	b.layer(3 * mib)
	stamp := b.clock
	st := b.measure()
	if st.Layer.Bytes != 3*mib || !st.Layer.At.Equal(stamp) {
		t.Errorf("layer = %+v", st.Layer)
	}
	if v := st.Volumes[0]; v.Name != "data" || v.Bytes < 2*mib || v.Bytes > 3*mib || v.ReadOnly || v.Error != "" {
		t.Errorf("data = %+v", v)
	}
	if v := st.Volumes[1]; v.Name != "cfg" || v.Bytes < 4*mib || !v.ReadOnly {
		t.Errorf("cfg = %+v", v)
	}
	b.wantProblem(st, "", "")

	// A limit is compared at once, without a new pass or container. Not with what is in
	// the volume that the container cannot write to.
	id := st.ContainerID
	b.apply(6*mib, "data:/data", "cfg:/cfg:ro")
	b.wantProblem(b.status(), "", "")
	b.apply(4*mib, "data:/data", "cfg:/cfg:ro")
	st = b.status()
	b.wantProblem(st, ReasonQuotaExceeded, "bytes of disk, disk_limit_bytes is 4194304 (writable layer 3145728, volume data 2")
	if st.ContainerID != id || st.State != "RUNNING" {
		t.Errorf("the container was touched: %+v", st)
	}

	// The next container begins with an empty layer: the old one's size is not its.
	b.f.stats = map[string]*criapi.ContainerStats{}
	b.f.crash("web", 1, "Error", b.clock.Add(-time.Hour), b.clock)
	if err := b.e.Converge(context.Background()); err != nil {
		t.Fatal(err)
	}
	b.clock = b.clock.Add(time.Hour)
	if err := b.e.Converge(context.Background()); err != nil {
		t.Fatal(err)
	}
	b.f.byName("web").CreatedAt = b.clock.UnixNano()
	st = b.measure()
	if st.ContainerID == id || !st.Layer.At.IsZero() || st.Layer.Error != "" {
		t.Errorf("new container: %+v", st)
	}
	b.wantProblem(st, "", "")
}

// What cannot be measured is not "within the limit", and does not fail the list.
func TestDiskUseUnknown(t *testing.T) {
	b := newDiskBed(t)
	b.apply(mib, "data:/data")
	b.f.statsErr = errors.New("snapshotter gone")
	st := b.measure()
	if !strings.Contains(st.Layer.Error, "snapshotter gone") {
		t.Errorf("layer = %+v", st.Layer)
	}
	b.wantProblem(st, ReasonDiskUseUnknown, "writable layer: container stats: snapshotter gone")

	b.write("data", "f", 2*mib) // more than the limit by itself
	b.wantProblem(b.measure(), ReasonQuotaExceeded, "uses at least ")

	b.f.statsErr = nil
	b.apply(8*mib, "data:/data")
	b.wantProblem(b.measure(), ReasonDiskUseUnknown, "the runtime does not say")
	b.layer(0) // as containerd reports a layer that it has not measured
	b.f.stats[b.f.byName("web").Id].WritableLayer.Timestamp = 0
	b.wantProblem(b.measure(), ReasonDiskUseUnknown, "the runtime does not say")
	b.layer(1)
	b.clock = b.clock.Add(time.Hour)
	b.wantProblem(b.measure(), ReasonDiskUseUnknown, "has not measured the writable layer since")
	b.layer(1)
	b.wantProblem(b.measure(), "", "")

	b.f.listErr = errors.New("no runtime")
	b.m.Measure(context.Background())
	b.f.listErr = nil
	b.wantProblem(b.status(), ReasonDiskUseUnknown, "could not list")

	b.wantProblem(b.measure(), "", "")
	b.clock = b.clock.Add(time.Hour) // the meter hangs
	b.wantProblem(b.status(), ReasonDiskUseUnknown, "not measured since")

	off := newDiskBed(t)
	off.e.diskMeasured = false
	off.apply(mib)
	off.wantProblem(off.status(), ReasonDiskUseUnknown, "--disk-interval 0")
}

// A container that cannot be made again because its volume filled the disk is still over.
func TestDiskLimitWithoutContainer(t *testing.T) {
	b := newDiskBed(t)
	b.f.createErr = map[string]error{"web": errors.New("no space left on device")}
	err := b.e.Apply(context.Background(), []Spec{{Name: "web", Image: "web:1", Restart: "always", Volumes: []string{"data:/data"}, DiskLimitBytes: mib}})
	if err == nil {
		t.Fatal("the create did not fail")
	}
	b.write("data", "f", 2*mib)
	st := b.measure()
	if st.ContainerID != "" || len(st.Volumes) != 1 || len(st.Problems) != 2 ||
		st.Problems[0].Reason != ReasonCreateFailed || st.Problems[1].Reason != ReasonQuotaExceeded {
		t.Errorf("status = %+v", st)
	}
}

func TestDiskUseOfVolumes(t *testing.T) {
	b := newDiskBed(t)
	b.apply(0)
	b.write("orphan", "a/b/f", 2*mib)
	b.write(".deleted-old.x", "f", mib)
	use := func() map[string]DiskReading {
		vols, err := b.e.Volumes(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]DiskReading{}
		for _, v := range vols {
			out[v.Name] = v.Use
		}
		return out
	}
	b.measure()
	if u := use(); u["orphan"].Bytes < 2*mib || u["old"].Bytes < mib || u["old"].Bytes >= 2*mib {
		t.Errorf("use = %+v", u)
	}
	// Another volume of the same name since the pass.
	b.clock = b.clock.Add(time.Second)
	b.e.mu.Lock()
	b.e.noteVolumeCreated("orphan")
	b.e.mu.Unlock()
	if u := use()["orphan"]; u != (DiskReading{}) {
		t.Errorf("new volume = %+v", u)
	}
}

func TestScanVolume(t *testing.T) {
	root := t.TempDir()
	scan := func(memory int) (uint64, error) {
		return scanVolume(context.Background(), root, "v", time.Minute, memory)
	}
	mk := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	outside := filepath.Join(root, "outside")
	mk(os.Mkdir(outside, 0o755))
	mk(os.WriteFile(filepath.Join(outside, "big"), make([]byte, 8*mib), 0o644))
	dir := filepath.Join(root, "v")
	mk(os.MkdirAll(filepath.Join(dir, "sub"), 0o755))
	mk(os.WriteFile(filepath.Join(dir, "sub", "f"), make([]byte, 2*mib), 0o644))
	mk(os.Link(filepath.Join(dir, "sub", "f"), filepath.Join(dir, "again")))
	mk(os.Symlink(outside, filepath.Join(dir, "link")))
	mk(os.Symlink(filepath.Join(outside, "big"), filepath.Join(dir, "biglink")))
	mk(syscall.Mkfifo(filepath.Join(dir, "fifo"), 0o644))
	mk(os.WriteFile(filepath.Join(dir, "sparse"), nil, 0o644))
	mk(os.Truncate(filepath.Join(dir, "sparse"), 1<<40))
	for i := range 1500 { // more than one read of the directory
		mk(os.WriteFile(filepath.Join(dir, "sub", fmt.Sprint("e", i)), nil, 0o644))
	}
	got, err := scan(volumeScanMemory)
	if err != nil || got < 2*mib || got >= 3*mib {
		t.Errorf("scan = %d, %v, want about 2 MiB", got, err)
	}
	if _, err := scan(oneEntry); !errors.Is(err, errScanMemory) {
		t.Errorf("scan with little memory: %v", err)
	}
	if _, err := scanVolume(context.Background(), root, "v", 0, volumeScanMemory); err == nil || !strings.Contains(err.Error(), "within") {
		t.Errorf("scan without time: %v", err)
	}
	mk(os.Symlink(outside, filepath.Join(root, "l")))
	if n, err := scanVolume(context.Background(), root, "l", time.Minute, volumeScanMemory); err == nil || n != 0 {
		t.Errorf("symlink as a volume = %d, %v", n, err)
	}
	if _, err := scanVolume(context.Background(), root, "none", time.Minute, volumeScanMemory); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("no volume: %v", err)
	}
	if os.Getuid() == 0 {
		t.Skip("root may look into every directory")
	}
	mk(os.Chmod(filepath.Join(dir, "sub"), 0))
	t.Cleanup(func() { os.Chmod(filepath.Join(dir, "sub"), 0o755) })
	if _, err := scan(volumeScanMemory); err == nil || err.Error() != "the agent may not look into 1 of its directories" {
		t.Errorf("closed directory: %v", err)
	}
}

// oneEntry is room for one remembered thing and not for two.
const oneEntry = 100

func TestDiskMetrics(t *testing.T) {
	b := newDiskBed(t)
	b.apply(0, "data:/data")
	collect := func() string {
		reg := prometheus.NewPedanticRegistry()
		reg.MustRegister(b.m)
		fams, err := reg.Gather()
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, f := range fams {
			for _, m := range f.Metric {
				s := strings.TrimPrefix(f.GetName(), "ksdk_workload_")
				for _, l := range m.Label {
					s += "/" + l.GetValue()
				}
				if strings.HasSuffix(f.GetName(), "_bytes") && m.Gauge.GetValue() > 0 {
					out = append(out, s)
				} else {
					out = append(out, fmt.Sprintf("%s=%v", s, m.Gauge.GetValue()))
				}
			}
		}
		return strings.Join(out, " ")
	}
	if got := collect(); got != "disk_sampled=0" {
		t.Errorf("before a pass: %s", got)
	}
	b.write("data", "f", mib)
	b.layer(5)
	b.measure()
	if got, want := collect(), "container_writable_layer_bytes/web container_writable_layer_measured/web=1 disk_sampled=1 volume_bytes/data volume_measured/data=1"; got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	b.f.statsErr = errors.New("E")
	b.measure()
	if got, want := collect(), "container_writable_layer_measured/web=0 disk_sampled=1 volume_bytes/data volume_measured/data=1"; got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func TestDiskLimitDeclaration(t *testing.T) {
	for limit, ok := range map[uint64]bool{0: true, 1: false, MinDiskLimitBytes - 1: false, MinDiskLimitBytes: true, 1 << 63: false} {
		s := Spec{Name: "web", Image: "web:1", DiskLimitBytes: limit}
		if err := s.Validate(); (err == nil) != ok {
			t.Errorf("disk_limit_bytes %d: %v", limit, err)
		}
	}
	s := Spec{Name: "web", Image: "web:1"}
	with := s
	with.DiskLimitBytes = mib
	if specHash(s) != specHash(with) {
		t.Error("disk_limit_bytes is in the spec hash")
	}
}

// A pass that the agent's end cuts short replaces nothing.
func TestDiskPassCutShort(t *testing.T) {
	b := newDiskBed(t)
	b.apply(0)
	b.layer(5)
	b.measure()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	b.f.statsErr = errors.New("E")
	b.m.Measure(ctx)
	if st := b.status(); st.Layer.Bytes != 5 || st.Layer.Error != "" {
		t.Errorf("layer = %+v", st.Layer)
	}
}

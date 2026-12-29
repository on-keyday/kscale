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
	"golang.org/x/sys/unix"
)

type diskBed struct {
	t     *testing.T
	f     *usageFake
	e     *Engine
	m     *DiskMeter
	clock time.Time // a pull's goroutine reads it too: written after e.pullWG.Wait
}

func newDiskBed(t *testing.T) *diskBed {
	b := &diskBed{t: t, clock: time.Unix(1_700_000_000, 0)}
	b.f = &usageFake{fakeRuntime: newFake(), stats: map[string]*criapi.ContainerStats{}, pids: map[string]int{}}
	b.f.images["web:1"] = true
	b.e = NewEngine(b.f, nil, WithVolumeRoot(filepath.Join(t.TempDir(), "volumes")))
	b.e.now = func() time.Time { return b.clock }
	b.e.stopper = unlockedStop{b.e, b.f}
	t.Cleanup(b.e.Close)
	b.m = NewDiskMeter(b.e, b.f, time.Minute, nil)
	return b
}

// unlockedStop stops while nothing else uses the fake. It waits forever if the engine's lock
// is held until it is done.
type unlockedStop struct {
	e *Engine
	f *usageFake
}

func (u unlockedStop) StopContainer(ctx context.Context, r *criapi.StopContainerRequest) (*criapi.StopContainerResponse, error) {
	u.e.mu.Lock()
	defer u.e.mu.Unlock()
	return u.f.StopContainer(ctx, r)
}

// nextAgent replaces the engine and the meter; the runtime keeps what it has.
func (b *diskBed) nextAgent(opts ...Option) {
	next := NewEngine(b.f, nil, append([]Option{WithVolumeRoot(b.e.volumeRoot)}, opts...)...)
	b.t.Cleanup(next.Close)
	next.now = func() time.Time { return b.clock }
	next.stopper = unlockedStop{next, b.f}
	b.e, b.m = next, NewDiskMeter(next, b.f, time.Minute, nil)
}

// converge converges, and again after each stop that it began.
func (b *diskBed) converge() error {
	b.t.Helper()
	select {
	case <-b.e.Wake(): // of a pass
	default:
	}
	for n := 0; ; n++ {
		if n == 20 {
			b.t.Fatal("each converge wakes the next")
		}
		err := b.e.Converge(context.Background())
		b.e.pullWG.Wait()
		b.e.diskStopWG.Wait()
		select {
		case <-b.e.Wake():
		default:
			return err
		}
	}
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
	b.e.pullWG.Wait()
	b.clock = b.clock.Add(time.Second)
	b.m.Measure(context.Background())
	return b.status()
}

// lasting makes as many passes as it takes for a failure to count.
func (b *diskBed) lasting() Status {
	b.t.Helper()
	for range diskFailures - 1 {
		b.measure()
	}
	return b.measure()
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
	st := b.lasting()
	if !strings.Contains(st.Layer.Error, "snapshotter gone") {
		t.Errorf("layer = %+v", st.Layer)
	}
	b.wantProblem(st, ReasonDiskUseUnknown, "writable layer: container stats: snapshotter gone")

	b.write("data", "f", 2*mib) // more than the limit by itself
	b.wantProblem(b.measure(), ReasonQuotaExceeded, "uses at least ")

	b.f.statsErr = nil
	b.apply(8*mib, "data:/data")
	b.wantProblem(b.lasting(), ReasonDiskUseUnknown, "the runtime does not say")
	b.layer(0) // as containerd reports a layer that it has not measured
	b.f.stats[b.f.byName("web").Id].WritableLayer.Timestamp = 0
	b.wantProblem(b.measure(), ReasonDiskUseUnknown, "the runtime does not say")
	b.layer(1)
	b.clock = b.clock.Add(time.Hour)
	b.wantProblem(b.lasting(), ReasonDiskUseUnknown, "has not measured the writable layer since")
	b.layer(1)
	b.wantProblem(b.measure(), "", "")

	b.clock = b.clock.Add(time.Second)
	b.f.listErr = errors.New("no runtime")
	for range diskFailures {
		b.m.Measure(context.Background())
	}
	b.f.listErr = nil
	b.wantProblem(b.status(), ReasonDiskUseUnknown, "list containers: no runtime")

	b.wantProblem(b.measure(), "", "")
	b.clock = b.clock.Add(time.Hour) // the meter hangs
	b.wantProblem(b.status(), ReasonDiskUseUnknown, "not measured since")

	off := newDiskBed(t)
	off.e.diskMeasured = false
	off.apply(mib)
	off.wantProblem(off.status(), ReasonDiskUseUnknown, "--disk-interval 0")
}

// A failure that does not last changes nothing: neither a container within its limit nor
// one that is over it.
func TestDiskFailureThatDoesNotLast(t *testing.T) {
	if diskFailures < 2 {
		t.Fatal("one failure counts")
	}
	stats := func(b *diskBed, err error) { b.f.statsErr = err }
	list := func(b *diskBed, err error) { b.f.listErr = err }
	root := func(b *diskBed, err error) {
		from, to := b.e.volumeRoot, b.e.volumeRoot+".away"
		if err == nil {
			os.Remove(from)
			from, to = to, from
		}
		if err := os.Rename(from, to); err != nil {
			b.t.Fatal(err)
		}
		if err != nil {
			if err := os.WriteFile(b.e.volumeRoot, nil, 0o644); err != nil {
				b.t.Fatal(err)
			}
		}
	}
	for name, fail := range map[string]func(*diskBed, error){"stats": stats, "list": list, "volume root": root} {
		for limit, reason := range map[uint64]string{16 * mib: "", 2 * mib: ReasonQuotaExceeded} {
			t.Run(fmt.Sprint(name, " ", limit), func(t *testing.T) {
				b := newDiskBed(t)
				b.apply(limit, "data:/data")
				b.write("data", "f", 3*mib)
				b.layer(3 * mib)
				b.wantProblem(b.measure(), reason, "")
				pass := func() Status {
					fail(b, errors.New("E"))
					b.clock = b.clock.Add(time.Second)
					b.m.Measure(context.Background())
					b.f.listErr = nil // List asks the runtime too
					return b.status()
				}
				for range 2 { // a success in between starts the count again
					for range diskFailures - 1 {
						st := pass()
						b.wantProblem(st, reason, "")
						if st.Layer.Bytes != 3*mib || st.Volumes[0].Bytes < 3*mib || st.Layer.Error+st.Volumes[0].Error != "" {
							t.Fatalf("the last reading is gone: %+v", st)
						}
						if name == "volume root" {
							fail(b, nil)
						}
					}
					if name != "volume root" {
						fail(b, nil)
					}
					b.wantProblem(b.measure(), reason, "")
				}
			})
		}
	}
}

// A scan that ends early has found a part. It counts if it is more than what was known,
// and one that gets less far does not take it back.
func TestDiskScanThatFindsAPart(t *testing.T) {
	b := newDiskBed(t)
	b.apply(3*mib, "data:/data")
	b.layer(1)
	b.write("data", "f", mib)
	b.wantProblem(b.measure(), "", "")

	t.Cleanup(func() { statAt = unix.Fstatat })
	statAt = func(fd int, path string, st *unix.Stat_t, flags int) error {
		err := unix.Fstatat(fd, path, st, flags)
		if path == "elsewhere" {
			st.Dev++
		}
		return err
	}
	b.write("data", "elsewhere", 1)
	b.write("data", "f", 4*mib)
	b.wantProblem(b.measure(), ReasonQuotaExceeded, "uses at least ")
	b.write("data", "f", 2*mib)
	b.wantProblem(b.measure(), ReasonQuotaExceeded, "uses at least ")
	b.wantProblem(b.measure(), ReasonDiskUseUnknown, "another filesystem")

	// What is found of a new volume is not hidden by what the one before it used.
	statAt = unix.Fstatat
	b.apply(8*mib, "data:/data")
	b.write("data", "f", 6*mib)
	b.wantProblem(b.measure(), "", "")
	b.clock = b.clock.Add(time.Second)
	b.e.mu.Lock()
	b.e.noteVolumeCreated("data")
	b.e.mu.Unlock()
	b.write("data", "f", 4*mib)
	statAt = func(fd int, path string, st *unix.Stat_t, flags int) error {
		err := unix.Fstatat(fd, path, st, flags)
		if path == "elsewhere" {
			st.Dev++
		}
		return err
	}
	b.apply(3*mib, "data:/data")
	b.wantProblem(b.measure(), ReasonQuotaExceeded, "uses at least 4")
}

// A declared volume that is not there, or is no directory, is not one that uses nothing.
func TestDiskUseOfMissingVolume(t *testing.T) {
	b := newDiskBed(t)
	b.apply(mib, "data:/data")
	b.layer(1)
	b.wantProblem(b.measure(), "", "")
	path := filepath.Join(b.e.volumeRoot, "data")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	st := b.measure()
	b.wantProblem(st, ReasonDiskUseUnknown, "volume data: it is not on the node")
	if st.Volumes[0].Error == "" || !st.Volumes[0].At.IsZero() {
		t.Errorf("missing volume = %+v", st.Volumes[0])
	}
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	b.wantProblem(b.measure(), ReasonDiskUseUnknown, "volume data: it is not a plain directory")

	// The volume of a declaration whose image is still pulled is not made yet: get says
	// so, and it is no problem of the container that runs.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	b.e.mu.Lock()
	spec := b.e.desired["web"]
	spec.Env = []string{"A=1"}
	b.e.desired["web"] = spec
	b.e.mu.Unlock()
	st = b.measure()
	b.wantProblem(st, "", "")
	if st.Volumes[0].Error != "it is not on the node" {
		t.Errorf("volume not made yet = %+v", st.Volumes[0])
	}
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

// A container can put something else in the place of a directory between its listing and
// its opening. What is there then was not listed, and is not counted.
func TestScanVolumeOfReplacedDirectory(t *testing.T) {
	for name, replace := range map[string]func(t *testing.T, sub, other string, st *unix.Stat_t, opened bool){
		"another directory": func(t *testing.T, sub, other string, _ *unix.Stat_t, opened bool) {
			if !opened {
				if err := errors.Join(os.Rename(sub, sub+".old"), os.Rename(other, sub)); err != nil {
					t.Fatal(err)
				}
			}
		},
		// The roots of filesystems have the same inode number.
		"a mount": func(_ *testing.T, _, _ string, st *unix.Stat_t, opened bool) {
			if opened {
				st.Dev++
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			sub, other := filepath.Join(root, "v", "sub"), filepath.Join(root, "other")
			for _, dir := range []string{sub, other} {
				if err := errors.Join(os.MkdirAll(dir, 0o755), os.WriteFile(filepath.Join(dir, "f"), make([]byte, 4*mib), 0o644)); err != nil {
					t.Fatal(err)
				}
			}
			t.Cleanup(func() { statAt = unix.Fstatat })
			opens, replaced := 0, 0
			statAt = func(fd int, path string, st *unix.Stat_t, flags int) error {
				err := unix.Fstatat(fd, path, st, flags)
				if path == "" {
					opens++
				}
				if path == "sub" || path == "" && opens == 2 {
					replaced++
					replace(t, sub, other, st, path == "")
				}
				return err
			}
			n, err := scanVolume(context.Background(), root, "v", time.Minute, volumeScanMemory)
			if err != nil || n >= mib || replaced != 2 {
				t.Errorf("scan = %d, %v after %d looks at sub; want less than 1 MiB", n, err, replaced)
			}
		})
	}
}

// What is on another filesystem is neither counted nor passed over in silence.
func TestScanVolumeWithAnotherFilesystem(t *testing.T) {
	root := t.TempDir()
	sub := filepath.Join(root, "v", "sub")
	if err := errors.Join(os.MkdirAll(sub, 0o755), os.WriteFile(filepath.Join(sub, "f"), make([]byte, 4*mib), 0o644),
		os.WriteFile(filepath.Join(root, "v", "own"), make([]byte, 2*mib), 0o644)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { statAt = unix.Fstatat })
	opens := 0
	statAt = func(fd int, path string, st *unix.Stat_t, flags int) error {
		err := unix.Fstatat(fd, path, st, flags)
		if path == "" {
			opens++
		}
		if path == "sub" || path == "f" || path == "" && opens > 1 {
			st.Dev++
		}
		return err
	}
	n, err := scanVolume(context.Background(), root, "v", time.Minute, volumeScanMemory)
	if n < 2*mib || n >= 3*mib || err == nil || !strings.HasPrefix(err.Error(), "1 directories or files in it are on another filesystem") {
		t.Errorf("scan = %d, %v, want about 2 MiB and an error", n, err)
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
	if got, want := collect(), "container_writable_layer_bytes/web container_writable_layer_measured/web=1 deleted_volumes=0 deleted_volumes_bytes=0 disk_sampled=1 volume_bytes/data volume_measured/data=1"; got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	b.write(".deleted-old.X", "f", mib)
	b.write(".deleted-old.Y", "f", mib)
	b.e.removals[filepath.Join(b.e.volumeRoot, ".deleted-old.Y")] = "not permitted"
	b.f.statsErr = errors.New("E")
	b.lasting()
	if st := b.e.Leftovers(); st == nil || st.LeftoverCount != 1 || st.LeftoverBytes < mib || st.LeftoverBytes >= 2*mib {
		t.Errorf("leftovers = %+v", st)
	}
	if got, want := collect(), "container_writable_layer_measured/web=0 deleted_volumes=2 deleted_volumes_bytes disk_sampled=1 volume_bytes/data volume_measured/data=1"; got != want {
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
	with.DiskLimitBytes, with.DiskLimitAction = mib, DiskActionStop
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

func TestDiskLimitActionDeclaration(t *testing.T) {
	for _, c := range []struct {
		action string
		limit  uint64
		ok     bool
	}{{"", 0, true}, {DiskActionReport, 0, true}, {DiskActionReport, mib, true}, {DiskActionStop, mib, true}, {DiskActionStop, 0, false}, {"kill", mib, false}} {
		s := Spec{Name: "web", Image: "web:1", DiskLimitBytes: c.limit, DiskLimitAction: c.action}
		if err := s.Validate(); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c, err)
		}
	}
}

package workload

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/cri"
	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
	"github.com/prometheus/client_golang/prometheus"
)

// gcFake is fakeRuntime with an image store: an image has the ID "sha256:<name>"
// unless ids says otherwise, and a container's image_ref is that ID.
type gcFake struct {
	*fakeRuntime
	engine    *Engine
	list      []*criapi.Image
	ids       map[string]string // image name -> ID
	use       diskUse
	attempts  []string // RemoveImage calls, by ID
	removed   []string
	removeErr map[string]error
	onRemove  func(id string)
	listErr   error // ListContainers
	statusErr error // ImageStatus
}

const gb = 1 << 30

func (f *gcFake) id(name string) string {
	if id := f.ids[name]; id != "" {
		return id
	}
	return "sha256:" + name
}

func (f *gcFake) CreateContainer(ctx context.Context, r *criapi.CreateContainerRequest) (*criapi.CreateContainerResponse, error) {
	resp, err := f.fakeRuntime.CreateContainer(ctx, r)
	if err == nil {
		f.ctrs[resp.ContainerId].ImageRef = f.id(r.Config.Image.Image)
	}
	return resp, err
}

func (f *gcFake) ListContainers(ctx context.Context, r *criapi.ListContainersRequest) (*criapi.ListContainersResponse, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	return f.fakeRuntime.ListContainers(ctx, r)
}

func (f *gcFake) ImageStatus(ctx context.Context, r *criapi.ImageStatusRequest) (*criapi.ImageStatusResponse, error) {
	if f.statusErr != nil {
		return nil, f.statusErr
	}
	resp, err := f.fakeRuntime.ImageStatus(ctx, r)
	if err == nil && resp.Image != nil {
		resp.Image.Id = f.id(r.Image.Image)
	}
	return resp, err
}

func (f *gcFake) ListImages(context.Context, *criapi.ListImagesRequest) (*criapi.ListImagesResponse, error) {
	return &criapi.ListImagesResponse{Images: slices.Clone(f.list)}, nil
}

func (f *gcFake) ImageFsInfo(context.Context, *criapi.ImageFsInfoRequest) (*criapi.ImageFsInfoResponse, error) {
	return &criapi.ImageFsInfoResponse{ImageFilesystems: []*criapi.FilesystemUsage{{FsId: &criapi.FilesystemIdentifier{Mountpoint: "/images"}}}}, nil
}

func (f *gcFake) RemoveImage(_ context.Context, r *criapi.RemoveImageRequest) (*criapi.RemoveImageResponse, error) {
	id := r.Image.Image
	if f.engine.mu.TryLock() {
		f.engine.mu.Unlock()
		return nil, errors.New("called without the engine's lock")
	}
	f.attempts = append(f.attempts, id)
	if err := f.removeErr[id]; err != nil {
		return nil, err
	}
	for _, img := range f.list {
		if img.Id == id {
			f.use.available += img.Size
		}
	}
	f.list = slices.DeleteFunc(f.list, func(img *criapi.Image) bool { return img.Id == id })
	f.imu.Lock()
	for name := range f.images {
		if f.id(name) == id {
			delete(f.images, name)
		}
	}
	f.imu.Unlock()
	f.removed = append(f.removed, id)
	if f.onRemove != nil {
		f.onRemove(id)
	}
	return &criapi.RemoveImageResponse{}, nil
}

// add puts an image of size GB, pulled from a registry, into the runtime.
func (f *gcFake) add(name string, size uint64) *criapi.Image {
	f.imu.Lock()
	f.images[name] = true
	f.imu.Unlock()
	img := &criapi.Image{Id: f.id(name), RepoTags: []string{name}, RepoDigests: []string{"r/" + name + "@sha256:d"}, Size: size * gb}
	f.list = append(f.list, img)
	return img
}

type gcTest struct {
	*gcFake
	e     *Engine
	g     *ImageGC
	clock time.Time
}

// newGC starts at 90 of 100 GB in use: 10 GB must go to be at the low 80%.
func newGC(t *testing.T) *gcTest {
	c := &gcTest{gcFake: &gcFake{fakeRuntime: newFake(), ids: map[string]string{}, removeErr: map[string]error{}, use: diskUse{100 * gb, 10 * gb}}, clock: time.Unix(1_000_000, 0)}
	c.e = NewEngine(c.gcFake, nil)
	c.engine = c.e
	t.Cleanup(c.e.Close)
	c.e.now = func() time.Time { return c.clock }
	c.g = NewImageGC(c.e, c.gcFake, DefaultImageGCPolicy, nil)
	c.g.now = c.e.now
	c.g.fsUse = func(path string) (diskUse, error) {
		if path != "/images" {
			t.Errorf("measured %q", path)
		}
		return c.use, nil
	}
	return c
}

// age makes a pass that sees what is unused, and lets MinUnused go by.
func (c *gcTest) age() {
	c.g.Sweep(context.Background())
	c.clock = c.clock.Add(c.g.policy.MinUnused)
}

func (c *gcTest) want(t *testing.T, names ...string) {
	t.Helper()
	var ids []string
	for _, n := range names {
		ids = append(ids, c.id(n))
	}
	if !slices.Equal(c.removed, ids) {
		t.Fatalf("removed %v, want %v", c.removed, ids)
	}
}

func (c *gcTest) metrics(t *testing.T) map[string]float64 {
	t.Helper()
	reg := prometheus.NewPedanticRegistry()
	reg.MustRegister(c.g)
	fams, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]float64{}
	for _, f := range fams {
		m := f.Metric[0]
		out[strings.TrimPrefix(f.GetName(), "ksdk_workload_image_")] = m.GetGauge().GetValue() + m.GetCounter().GetValue()
	}
	return out
}

func TestImageGCRemovesWhatIsNotDeclared(t *testing.T) {
	ctx := context.Background()
	c := newGC(t)
	c.add("old", 20)
	if err := c.e.Apply(ctx, []Spec{{Name: "web", Image: "old", Restart: "always"}}); err != nil {
		t.Fatal(err)
	}
	c.age()
	c.g.Sweep(ctx)
	c.want(t) // it runs
	c.add("new", 1)
	if err := c.e.Apply(ctx, []Spec{{Name: "web", Image: "new", Restart: "always"}}); err != nil {
		t.Fatal(err)
	}
	c.g.Sweep(ctx)
	c.want(t) // only just unused
	c.clock = c.clock.Add(c.g.policy.MinUnused - time.Second)
	c.g.Sweep(ctx)
	c.want(t)
	c.clock = c.clock.Add(time.Second)
	c.g.Sweep(ctx)
	c.want(t, "old")
	m := c.metrics(t)
	if m["gc_removed_total"] != 1 || m["gc_removed_bytes_total"] != 20*gb || m["gc_ok"] != 1 || m["fs_available_bytes"] != 30*gb || m["fs_capacity_bytes"] != 100*gb {
		t.Fatalf("metrics %v", m)
	}
	c.clock = c.clock.Add(time.Hour) // no pass since
	if m := c.metrics(t); m["gc_ok"] != 0 || m["fs_capacity_bytes"] != 0 {
		t.Fatalf("stale metrics %v", m)
	}
}

func TestImageGCBelowHighRemovesNothing(t *testing.T) {
	c := newGC(t)
	c.use.available = 16 * gb
	c.add("old", 1)
	_ = c.e.Apply(context.Background(), nil)
	c.age()
	c.g.Sweep(context.Background())
	c.want(t)
	c.use.available = 15 * gb // the time below the threshold counted
	c.g.Sweep(context.Background())
	c.want(t, "old")
}

// What may be needed again without the control plane saying so stays, and so does what
// is not the engine's to judge.
func TestImageGCKeeps(t *testing.T) {
	ctx := context.Background()
	c := newGC(t)
	c.use.available = 0
	for _, n := range []string{"runs", "exited", "failing", "good", "foreign", "tag"} {
		c.add(n, 1)
	}
	c.add("pinned", 1).Pinned = true
	c.add("imported", 1).RepoDigests = nil
	c.add("gone", 1)
	c.createErr = map[string]error{"failing": errors.New("no such command")}
	c.pullErr = errors.New("no such image")
	c.ctrs["other"] = &criapi.Container{Id: "other", Metadata: &criapi.ContainerMetadata{Name: "other"}, ImageRef: "r/foreign@sha256:d", State: criapi.ContainerState_CONTAINER_EXITED}
	_ = c.e.Apply(ctx, []Spec{
		{Name: "runs", Image: "runs", Restart: "always"},
		{Name: "exited", Image: "exited", Restart: "always"},
		{Name: "failing", Image: "failing", Restart: "always"},
		{Name: "tagged", Image: "tag", Restart: "always"},
		{Name: "updating", Image: "not-there", Restart: "always"},
	})
	c.e.pullWG.Wait() // the pull reads the clock
	if c.byName("failing") != nil || c.byName("runs") == nil {
		t.Fatal("setup")
	}
	c.crash("exited", 1, "Error", c.clock, c.clock)
	c.e.rollouts["updating"] = &rollout{good: &Spec{Name: "updating", Image: "good"}, goodHash: "h"}
	// The tag now leads to another image: the container's own stays as well.
	c.ids["tag"] = "sha256:tag2"
	c.list = append(c.list, &criapi.Image{Id: "sha256:tag2", RepoTags: []string{"tag"}, RepoDigests: []string{"r/tag@sha256:d2"}, Size: gb})

	c.age()
	c.g.Sweep(ctx)
	c.want(t, "gone")
}

func TestImageGCOrderAndStop(t *testing.T) {
	ctx := context.Background()
	c := newGC(t)
	_ = c.e.Apply(ctx, nil)
	c.add("first", 4)
	c.g.Sweep(ctx)
	c.clock = c.clock.Add(time.Minute)
	c.add("small", 1)
	c.add("large", 6)
	c.age()
	c.g.Sweep(ctx)
	c.want(t, "first", "large") // 10 GB: enough

	// A filesystem that does not show the space at once does not cost more images.
	c = newGC(t)
	_ = c.e.Apply(ctx, nil)
	c.add("a", 10)
	c.add("b", 9)
	c.g.fsUse = func(string) (diskUse, error) { return diskUse{100 * gb, 10 * gb}, nil }
	c.age()
	c.g.Sweep(ctx)
	c.want(t, "a")
}

func TestImageGCRemoveFails(t *testing.T) {
	ctx := context.Background()
	c := newGC(t)
	c.add("stuck", 9)
	c.add("next", 8)
	spec := []Spec{{Name: "web", Image: "web", Restart: "always"}}
	c.add("web", 1)
	if err := c.e.Apply(ctx, spec); err != nil {
		t.Fatal(err)
	}
	c.removeErr["sha256:stuck"] = &cri.StatusError{Code: 13, Message: "busy"}
	c.age()
	c.g.Sweep(ctx)
	c.want(t, "next")
	if m := c.metrics(t); m["gc_remove_failures_total"] != 1 || m["gc_removed_total"] != 1 || m["gc_ok"] != 1 {
		t.Fatalf("metrics %v", m)
	}
	if err := c.e.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	// No answer at all ends the pass. The image that failed before is tried last, so
	// it does not hold up the other.
	c.use.available = 0
	c.add("later", 1)
	c.age()
	c.attempts, c.removed = nil, nil
	c.removeErr["sha256:stuck"] = errors.New("connection failed")
	c.g.Sweep(ctx)
	c.want(t, "later")
	if m := c.metrics(t); !slices.Equal(c.attempts, []string{"sha256:later", "sha256:stuck"}) || m["gc_ok"] != 0 {
		t.Fatalf("attempts %v, metrics %v", c.attempts, m)
	}
	delete(c.removeErr, "sha256:stuck")
	c.g.Sweep(ctx)
	c.want(t, "later", "stuck")
}

// No answer about one image ends the pass before the others are asked for.
func TestImageGCNoAnswer(t *testing.T) {
	ctx := context.Background()
	c := newGC(t)
	_ = c.e.Apply(ctx, nil)
	c.add("a", 5)
	c.add("b", 4)
	c.removeErr["sha256:a"] = errors.New("connection failed")
	c.age()
	c.g.Sweep(ctx)
	if !slices.Equal(c.attempts, []string{"sha256:a"}) {
		t.Fatalf("attempts %v", c.attempts)
	}
	c.g.Sweep(ctx)
	c.want(t, "b")
}

// Not knowing any more what is in use is no failed removal, and ends the pass.
func TestImageGCUseUnknownMidPass(t *testing.T) {
	ctx := context.Background()
	c := newGC(t)
	_ = c.e.Apply(ctx, nil)
	c.add("a", 3)
	c.add("b", 2)
	c.onRemove = func(string) { c.listErr = &cri.StatusError{Code: 14, Message: "unavailable"} }
	c.age()
	c.g.Sweep(ctx)
	c.want(t, "a")
	if m := c.metrics(t); m["gc_remove_failures_total"] != 0 || m["gc_ok"] != 0 {
		t.Fatalf("metrics %v", m)
	}
}

// An image that is declared again while others are removed stays.
func TestImageGCDeclaredMeanwhile(t *testing.T) {
	ctx := context.Background()
	c := newGC(t)
	_ = c.e.Apply(ctx, nil)
	c.add("a", 3)
	c.add("b", 2)
	c.onRemove = func(string) { c.e.desired["b"] = Spec{Name: "b", Image: "b"} } // the lock is held
	c.age()
	c.g.Sweep(ctx)
	c.want(t, "a")
}

func TestImageGCNotKnown(t *testing.T) {
	ctx := context.Background()
	c := newGC(t)
	c.add("old", 5)
	c.age()
	c.g.Sweep(ctx)
	c.want(t) // no desired set yet
	if m := c.metrics(t); m["gc_ok"] != 1 || m["fs_capacity_bytes"] == 0 {
		t.Fatalf("metrics %v", m)
	}
	c.add("web", 1)
	_ = c.e.Apply(ctx, []Spec{{Name: "web", Image: "web", Restart: "always"}})
	c.age()
	for _, set := range []*error{&c.listErr, &c.statusErr} {
		*set = &cri.StatusError{Code: 14, Message: "unavailable"}
		c.g.Sweep(ctx)
		c.want(t)
		if m := c.metrics(t); m["gc_ok"] != 0 {
			t.Fatalf("metrics %v", m)
		}
		*set = nil
	}
	c.g.Sweep(ctx)
	c.want(t, "old")
}

func TestImageGCPolicy(t *testing.T) {
	if err := DefaultImageGCPolicy.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, p := range []ImageGCPolicy{{0, 85, 80, 0}, {1, 80, 80, 0}, {1, 101, 80, 0}, {1, 85, 0, 0}, {1, 85, 80, -1}} {
		if p.Validate() == nil {
			t.Errorf("%+v is accepted", p)
		}
	}
}

func TestDiskUseOf(t *testing.T) {
	dir := t.TempDir()
	want, err := diskUseOf(dir)
	if err != nil || want.capacity == 0 || want.available > want.capacity {
		t.Fatalf("%+v, %v", want, err)
	}
	if _, err := diskUseOf(filepath.Join(dir, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a missing directory: %v", err)
	}
	if os.Getuid() == 0 {
		t.Skip("root may look into any directory")
	}
	closed := filepath.Join(dir, "closed")
	if err := os.MkdirAll(filepath.Join(closed, "snapshots"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(closed, 0); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(closed, 0o700)
	if got, err := diskUseOf(filepath.Join(closed, "snapshots")); err != nil || got.capacity != want.capacity {
		t.Fatalf("below a closed directory: %+v, %v", got, err)
	}
}

func TestMountBetween(t *testing.T) {
	const info = "1 0 8:1 / / rw - ext4 a rw\n" +
		"2 1 8:2 / /var rw - ext4 b rw\n" +
		"3 1 8:3 / /var/lib/ctr/my\\040images rw - ext4 c rw\n"
	for _, c := range []struct{ dir, path, want string }{
		{"/var", "/var/lib/ctr/my images/overlay", "/var/lib/ctr/my images"},
		{"/var", "/var/lib/ctr/my images", "/var/lib/ctr/my images"},
		{"/var", "/var/lib/ctr/my images2", ""},
		{"/var", "/var/lib/other", ""},
		{"/", "/var/lib", "/var"},
	} {
		if got := mountBetween(info, c.dir, c.path); got != c.want {
			t.Errorf("%s, %s: %q, want %q", c.dir, c.path, got, c.want)
		}
	}
}

package workload

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/on-keyday/kscale/cri"
	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
	"github.com/prometheus/client_golang/prometheus"
)

// ImageStore is what ImageGC asks the runtime about its images. *cri.CRI satisfies it.
type ImageStore interface {
	ListImages(context.Context, *criapi.ListImagesRequest) (*criapi.ListImagesResponse, error)
	RemoveImage(context.Context, *criapi.RemoveImageRequest) (*criapi.RemoveImageResponse, error)
	ImageFsInfo(context.Context, *criapi.ImageFsInfoRequest) (*criapi.ImageFsInfoResponse, error)
}

// ImageGCPolicy says when images are removed.
type ImageGCPolicy struct {
	Interval time.Duration // between two passes
	// A pass that finds HighPercent or more of the images' filesystem in use
	// removes images until LowPercent is.
	HighPercent, LowPercent int
	// MinUnused is how long an image must have been unused to be removed.
	MinUnused time.Duration
}

// DefaultImageGCPolicy starts before the control plane's disk_low alert, which is
// at 10% available.
var DefaultImageGCPolicy = ImageGCPolicy{Interval: 5 * time.Minute, HighPercent: 85, LowPercent: 80, MinUnused: 10 * time.Minute}

func (p ImageGCPolicy) Validate() error {
	if p.Interval <= 0 || p.MinUnused < 0 {
		return fmt.Errorf("interval %s, minimum unused time %s: want more than 0, and not less than 0", p.Interval, p.MinUnused)
	}
	if p.LowPercent < 1 || p.LowPercent >= p.HighPercent || p.HighPercent > 100 {
		return fmt.Errorf("low %d%%, high %d%%: want 1 <= low < high <= 100", p.LowPercent, p.HighPercent)
	}
	return nil
}

// ImageGC removes images nobody uses while the filesystem that holds them is nearly
// full, the one unused for longest first (docs/container-image-gc.md). The runtime
// never does that itself: to it, an image with a name is in use.
//
// An image stays, however full the disk is, if
//   - a CRI container of the runtime was made from it, in any state and whoever's it is
//     (the runtime would not refuse, and the container could not be recreated);
//   - the engine may create a container from it without being told anything new: it is
//     declared, or of the last healthy declaration (rollout.go);
//   - the runtime has it pinned, as containerd does its sandbox image;
//   - it has no digest of a registry: it was imported by hand, and may be nowhere else.
//
// Since when an image is unused is only known from the passes of this process, so an
// agent that restarts waits MinUnused again and has lost the order.
type ImageGC struct {
	engine *Engine
	rt     ImageStore
	policy ImageGCPolicy
	logger *slog.Logger
	now    func() time.Time
	fsUse  func(path string) (diskUse, error)

	unusedSince map[string]time.Time // by image ID (Sweep only)
	refused     map[string]bool      // whose last removal failed, by image ID (Sweep only)
	failing     bool                 // the last pass failed, and that was logged (Sweep only)
	short       bool                 // likewise: it could not free enough (Sweep only)

	mu                              sync.Mutex
	last                            diskUse
	ok                              bool // last pass: everything could be read
	at                              time.Time
	removed, removedBytes, failures uint64
}

// NewImageGC collects the images of engine's runtime over rt once Run is called. rt
// should have a connection of its own: a removal may take longer than other calls, and
// a call that times out ends the connection.
func NewImageGC(engine *Engine, rt ImageStore, policy ImageGCPolicy, logger *slog.Logger) *ImageGC {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &ImageGC{engine: engine, rt: rt, policy: policy, logger: logger, now: time.Now, fsUse: diskUseOf, unusedSince: map[string]time.Time{}, refused: map[string]bool{}}
}

// Run makes a pass every Interval until ctx ends.
func (g *ImageGC) Run(ctx context.Context) {
	t := time.NewTicker(g.policy.Interval)
	defer t.Stop()
	for {
		g.Sweep(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Sweep makes one pass. Not for concurrent use.
func (g *ImageGC) Sweep(ctx context.Context) {
	use, err := g.sweep(ctx)
	g.mu.Lock()
	g.last, g.ok, g.at = use, err == nil, g.now()
	g.mu.Unlock()
	if err != nil && !g.failing && ctx.Err() == nil {
		g.logger.Warn("workload: image GC pass failed", "error", err)
	}
	g.failing = err != nil
}

// sweep returns the use of the images' filesystem after the pass (zero = not known).
// A failed RemoveImage is counted, not returned.
func (g *ImageGC) sweep(ctx context.Context) (diskUse, error) {
	// Also with room to spare: since when an image is unused must be known by the time
	// there is none.
	unused, known, err := g.unused(ctx)
	if err != nil {
		return diskUse{}, err
	}
	path, err := g.imageFs(ctx)
	if err != nil {
		return diskUse{}, err
	}
	use, err := g.fsUse(path)
	if err != nil {
		return diskUse{}, fmt.Errorf("the images' filesystem: %w", err)
	}
	if use.percent() < g.policy.HighPercent {
		g.short = false
		return use, nil
	}
	if !known {
		return use, nil // what is declared is not known yet: nothing counts as unused
	}

	// The runtime's size of an image is of the compressed layers, and counts those it
	// shares: neither it nor the filesystem (which may free late) is enough alone to
	// tell when to stop. Whichever says so first; the next pass measures again.
	want, freed := use.toFree(g.policy.LowPercent), uint64(0)
	for _, img := range unused {
		if use.percent() <= g.policy.LowPercent || freed >= want || ctx.Err() != nil {
			break
		}
		if g.now().Sub(g.unusedSince[img.Id]) < g.policy.MinUnused {
			continue
		}
		tried, err := g.remove(ctx, img)
		if err != nil && !tried {
			return use, err
		}
		if err != nil {
			g.refused[img.Id] = true
			g.mu.Lock()
			g.failures++
			g.mu.Unlock()
			g.logger.Warn("workload: unused image not removed", "image", imageName(img), "image_id", img.Id, "error", err)
			if st := (*cri.StatusError)(nil); !errors.As(err, &st) {
				return use, fmt.Errorf("remove images: %w", err) // no answer: likely none for the others either
			}
			continue
		}
		if !tried {
			continue // in use by now
		}
		g.logger.Info("workload: unused image removed: the disk is nearly full", "image", imageName(img), "image_id", img.Id,
			"unused_since", g.unusedSince[img.Id], "size", img.Size, "disk_used_percent", use.percent())
		delete(g.unusedSince, img.Id)
		freed += img.Size
		g.mu.Lock()
		g.removed++
		g.removedBytes += img.Size
		g.mu.Unlock()
		if now, err := g.fsUse(path); err == nil {
			use = now
		}
	}
	short := use.percent() >= g.policy.HighPercent && freed < want && ctx.Err() == nil
	if short && !g.short {
		g.logger.Warn("workload: the images' filesystem is nearly full, and no more images can be removed for now",
			"path", path, "used_percent", use.percent(), "high_percent", g.policy.HighPercent)
	}
	g.short = short
	return use, nil
}

// unused lists the images that may be removed, first the one to remove first, and
// notes since when each is unused. known is false while the engine has no desired set.
func (g *ImageGC) unused(ctx context.Context) (unused []*criapi.Image, known bool, err error) {
	resp, err := g.rt.ListImages(ctx, &criapi.ListImagesRequest{})
	if err != nil {
		return nil, false, fmt.Errorf("list images: %w", err)
	}
	g.engine.mu.Lock()
	used, known, err := g.engine.imagesInUse(ctx)
	g.engine.mu.Unlock()
	if err != nil || !known {
		return nil, known, err
	}
	now, since, refused := g.now(), map[string]time.Time{}, map[string]bool{}
	for _, img := range resp.Images {
		if img.Id == "" || img.Pinned || len(img.RepoDigests) == 0 || used.has(img) {
			continue
		}
		since[img.Id] = now
		if t, ok := g.unusedSince[img.Id]; ok {
			since[img.Id] = t
		}
		if g.refused[img.Id] {
			refused[img.Id] = true
		}
		unused = append(unused, img)
	}
	g.unusedSince, g.refused = since, refused
	slices.SortFunc(unused, func(a, b *criapi.Image) int {
		// One that could not be removed goes last: it must not hold up the others at
		// every pass.
		if refused[a.Id] != refused[b.Id] {
			if refused[a.Id] {
				return 1
			}
			return -1
		}
		// Of those unused for equally long the largest: fewer have to go.
		return cmp.Or(since[a.Id].Compare(since[b.Id]), cmp.Compare(b.Size, a.Size), cmp.Compare(a.Id, b.Id))
	})
	return unused, true, nil
}

// remove removes img, with all its names, unless it has come into use since it was
// listed. Under the engine's lock: an Apply in between could declare the image, find
// it there, and take the old container down for one that can then not be created. One
// image at a time, so that others get the lock in between. tried: the runtime was asked,
// and err is its answer.
func (g *ImageGC) remove(ctx context.Context, img *criapi.Image) (tried bool, err error) {
	g.engine.mu.Lock()
	defer g.engine.mu.Unlock()
	used, known, err := g.engine.imagesInUse(ctx)
	if err != nil || !known || used.has(img) {
		return false, err
	}
	_, err = g.rt.RemoveImage(ctx, &criapi.RemoveImageRequest{Image: &criapi.ImageSpec{Image: img.Id}})
	return true, err
}

// imageFs is the directory the runtime unpacks images in.
func (g *ImageGC) imageFs(ctx context.Context) (string, error) {
	resp, err := g.rt.ImageFsInfo(ctx, &criapi.ImageFsInfoRequest{})
	if err != nil {
		return "", fmt.Errorf("image filesystem info: %w", err)
	}
	// The first is the default snapshotter's.
	if len(resp.ImageFilesystems) == 0 || resp.ImageFilesystems[0].FsId == nil || resp.ImageFilesystems[0].FsId.Mountpoint == "" {
		return "", errors.New("the runtime does not say where its images are")
	}
	return resp.ImageFilesystems[0].FsId.Mountpoint, nil
}

// imageRefs are image IDs, and digests where a runtime names an image by those.
type imageRefs map[string]bool

func (r imageRefs) has(img *criapi.Image) bool {
	return r[img.Id] || slices.ContainsFunc(img.RepoDigests, func(d string) bool { return r[d] })
}

// imagesInUse is every image that must stay (ImageGC). known is false while there is no
// desired set. An error means that the answer would not be complete. Called with e.mu
// held.
func (e *Engine) imagesInUse(ctx context.Context) (used imageRefs, known bool, err error) {
	if !e.known {
		return nil, false, nil
	}
	// All of the runtime's (CRI) containers, not only the managed ones.
	list, err := e.rt.ListContainers(ctx, &criapi.ListContainersRequest{})
	if err != nil {
		return nil, true, fmt.Errorf("list containers: %w", err)
	}
	used = imageRefs{}
	for _, c := range list.Containers {
		// Not its declared name: that may lead to another image by now.
		used[c.ImageId], used[c.ImageRef] = true, true
	}
	names := map[string]bool{}
	for _, s := range e.desired {
		names[s.Image] = true
		if r := e.rollouts[s.Name]; r != nil && r.good != nil {
			names[r.good.Image] = true
		}
	}
	for name := range names {
		st, err := e.rt.ImageStatus(ctx, &criapi.ImageStatusRequest{Image: &criapi.ImageSpec{Image: name}})
		if err != nil {
			return nil, true, fmt.Errorf("image status %q: %w", name, err)
		}
		if st.Image != nil {
			used[st.Image.Id] = true
		}
	}
	delete(used, "")
	return used, true, nil
}

func imageName(img *criapi.Image) string {
	if len(img.RepoTags) > 0 {
		return img.RepoTags[0]
	}
	return img.RepoDigests[0] // unused lists none without
}

// diskUse is a filesystem's size and what of it an ordinary user can still write.
type diskUse struct{ capacity, available uint64 }

// percent is how much is not available, rounded up.
func (d diskUse) percent() int {
	if d.capacity == 0 {
		return 0
	}
	return 100 - int(float64(d.available)/float64(d.capacity)*100)
}

// toFree is how much must become available for percent to be low.
func (d diskUse) toFree(low int) uint64 {
	target := uint64(float64(d.capacity) * float64(100-low) / 100)
	return target - min(target, d.available)
}

const mountinfoPath = "/proc/self/mountinfo"

// diskUseOf measures the filesystem path is on. The runtime's directory can be closed
// to the agent's user; then the nearest directory above that is not closed answers,
// unless something is mounted between the two.
func diskUseOf(path string) (diskUse, error) {
	if !filepath.IsAbs(path) {
		return diskUse{}, fmt.Errorf("%q is not an absolute path", path)
	}
	path = filepath.Clean(path)
	for dir := path; ; dir = filepath.Dir(dir) {
		var st syscall.Statfs_t
		err := syscall.Statfs(dir, &st)
		if errors.Is(err, syscall.EACCES) && dir != "/" {
			continue
		}
		if err != nil {
			return diskUse{}, fmt.Errorf("statfs %s: %w", dir, err)
		}
		if dir != path {
			real, err := filepath.EvalSymlinks(dir)
			if err != nil {
				return diskUse{}, err
			}
			mounts, err := os.ReadFile(mountinfoPath)
			if err != nil {
				return diskUse{}, err
			}
			if m := mountBetween(string(mounts), real, filepath.Join(real, strings.TrimPrefix(path, dir))); m != "" {
				return diskUse{}, fmt.Errorf("%s is on the filesystem mounted at %s, which the agent's user may not look at", path, m)
			}
		}
		if st.Blocks == 0 {
			return diskUse{}, fmt.Errorf("the filesystem of %s reports no size", dir)
		}
		return diskUse{capacity: st.Blocks * uint64(st.Frsize), available: st.Bavail * uint64(st.Frsize)}, nil
	}
}

// mountBetween is a mount point below dir that path is at or below ("" = none).
func mountBetween(mountinfo, dir, path string) string {
	below := func(p, dir string) bool { return strings.HasPrefix(p, strings.TrimSuffix(dir, "/")+"/") }
	for line := range strings.Lines(mountinfo) {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		m := unescapeMount(fields[4])
		if m != dir && below(m, dir) && (m == path || below(path, m)) {
			return m
		}
	}
	return ""
}

// unescapeMount undoes the kernel's octal escapes (\040 for a space).
func unescapeMount(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func imageDesc(name, help string) *prometheus.Desc {
	return prometheus.NewDesc("ksdk_workload_image_"+name, help, nil, nil)
}

var (
	imageFsCapacityDesc  = imageDesc("fs_capacity_bytes", "Size of the filesystem the container runtime unpacks images on. No series: not known (see gc_ok).")
	imageFsAvailableDesc = imageDesc("fs_available_bytes", "What is available on the filesystem the container runtime unpacks images on. No series: not known (see gc_ok).")
	imageRemovedDesc     = imageDesc("gc_removed_total", "Unused images the agent removed because that filesystem was nearly full, since the agent started.")
	imageRemovedByteDesc = imageDesc("gc_removed_bytes_total", "Size of those images as the runtime gives it (containerd: compressed, shared layers counted for each image). The space that became free differs.")
	imageFailuresDesc    = imageDesc("gc_remove_failures_total", "Unused images the agent tried to remove and could not, counted at every try, since the agent started.")
	imageGCOKDesc        = imageDesc("gc_ok", "Whether the last look at the images and their filesystem was complete and is recent. At 0 unused images are not removed. Also 1 while nothing is removed because the agent has no desired set yet.")
)

// Describe implements prometheus.Collector.
func (g *ImageGC) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range []*prometheus.Desc{imageFsCapacityDesc, imageFsAvailableDesc, imageRemovedDesc, imageRemovedByteDesc, imageFailuresDesc, imageGCOKDesc} {
		ch <- d
	}
}

// Collect implements prometheus.Collector with the state after the last pass.
func (g *ImageGC) Collect(ch chan<- prometheus.Metric) {
	g.mu.Lock()
	defer g.mu.Unlock()
	gauge := func(d *prometheus.Desc, v float64) {
		ch <- prometheus.MustNewConstMetric(d, prometheus.GaugeValue, v)
	}
	count := func(d *prometheus.Desc, v uint64) {
		ch <- prometheus.MustNewConstMetric(d, prometheus.CounterValue, float64(v))
	}
	count(imageRemovedDesc, g.removed)
	count(imageRemovedByteDesc, g.removedBytes)
	count(imageFailuresDesc, g.failures)
	recent := g.now().Sub(g.at) <= 3*g.policy.Interval
	if recent && g.last.capacity > 0 {
		gauge(imageFsCapacityDesc, float64(g.last.capacity))
		gauge(imageFsAvailableDesc, float64(g.last.available))
	}
	if g.ok && recent {
		gauge(imageGCOKDesc, 1)
	} else {
		gauge(imageGCOKDesc, 0)
	}
}

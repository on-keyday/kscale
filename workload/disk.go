package workload

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math"
	"os"
	"strings"
	"sync"
	"time"

	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/sys/unix"
)

// How much disk the containers and the volumes use, and whether that is more than
// Spec.DiskLimitBytes (docs/container-disk.md). Here it is measured and compared; what is
// done about it, if that is declared, is in diskhold.go.

// MinDiskLimitBytes is the smallest disk limit. An empty volume and an empty writable
// layer take some blocks already; a limit below this is a typo for a larger unit.
const MinDiskLimitBytes = 1 << 20

// Spec.DiskLimitAction values; "" is DiskActionReport.
const (
	DiskActionReport = "report"
	DiskActionStop   = "stop"
)

func validateDiskLimit(bytes uint64, action string) error {
	switch action {
	case "", DiskActionReport:
	case DiskActionStop:
		if bytes == 0 {
			return errors.New(`disk_limit_action "stop" needs disk_limit_bytes`)
		}
	default:
		return fmt.Errorf("unknown disk_limit_action %q (want report or stop)", action)
	}
	if bytes != 0 && bytes < MinDiskLimitBytes {
		return fmt.Errorf("disk_limit_bytes %d: below the %d byte (1 MiB) floor", bytes, MinDiskLimitBytes)
	}
	if bytes > math.MaxInt64 {
		return fmt.Errorf("disk_limit_bytes %d: larger than any filesystem", bytes)
	}
	return nil
}

const (
	// volumeScanLimit is how long one pass looks at one volume. What it has found by
	// then is a lower bound.
	volumeScanLimit = 30 * time.Second
	// volumeScanMemory bounds what a scan remembers, in bytes, about: the directories
	// still to look at, and the files with several names. A container decides how many
	// of those there are.
	volumeScanMemory = 64 << 20
	// diskRest is how many times as long as a pass took the meter rests after it, if
	// that is longer than its interval: large volumes are looked at less often.
	diskRest = 4
	// layerGrace is how old a running container is before it counts as a failure that
	// the runtime has no size of its writable layer. containerd looks at its snapshots
	// every 10 seconds unless configured otherwise.
	layerGrace = time.Minute
	// diskFailures is how many passes in a row something must have failed to be measured
	// for that to be a problem of the containers with a limit. One call that times out
	// is none.
	diskFailures = 3
	// layerStale is how old the runtime's size of a layer may be.
	layerStale = 10 * time.Minute
)

// DiskReading is one measured size.
type DiskReading struct {
	Bytes uint64
	// At is when the measurement began (zero = there is none, and Bytes means nothing).
	At time.Time
	// Error is why there is none, or, with At set, why Bytes is only a lower bound.
	// Without either it has not been measured yet.
	Error string
	// Failed is how many passes in a row could not measure it, or not all of it. The
	// first ones may leave the reading before them in place (settle).
	Failed int
}

// settle is what is known after a pass that read cur, prev being what was known before
// it (zero = nothing). Until a failure has lasted, the larger of the two stays: a container
// that was over its limit is not taken to be within it because a scan got less far.
func settle(prev, cur DiskReading) DiskReading {
	if cur.Error == "" {
		return cur
	}
	cur.Failed = max(cur.Failed, prev.Failed+1)
	if cur.Failed < diskFailures && !prev.At.IsZero() && prev.Bytes >= cur.Bytes {
		prev.Failed = cur.Failed
		return prev
	}
	return cur
}

// VolumeUse is the size of one volume that a container mounts.
type VolumeUse struct {
	Name     string
	ReadOnly bool // the container cannot write to it, so its limit does not count it
	missing  bool // there is no such volume on the node
	DiskReading
}

// diskSample is what one pass of the DiskMeter measured.
type diskSample struct {
	at, until time.Time              // when it began, and when the next one is overdue
	layers    map[string]layerSample // by container ID
	volumes   map[string]DiskReading // by the name of the entry in the volume root
	read      map[string]DiskReading // volumes as this pass read them, before settle
	// noLayers and noVolumes stand for those that are not in the maps, if the runtime's
	// containers or the volume root could not be listed.
	noLayers, noVolumes DiskReading
}

type layerSample struct {
	container string
	DiskReading
}

// DiskRuntime is what DiskMeter asks the runtime. *cri.CRI satisfies it.
type DiskRuntime interface {
	ListContainers(context.Context, *criapi.ListContainersRequest) (*criapi.ListContainersResponse, error)
	ListContainerStats(context.Context, *criapi.ListContainerStatsRequest) (*criapi.ListContainerStatsResponse, error)
}

// DiskMeter measures the writable layer of every managed container, which the runtime
// knows, and every volume of the node, which it walks. The engine reports the last
// pass (Status.Layer, Status.Volumes, VolumeStatus.Use). Neither the walk nor the
// runtime's answer is waited for under the engine's lock.
type DiskMeter struct {
	engine   *Engine
	rt       DiskRuntime
	interval time.Duration
	logger   *slog.Logger
	failing  map[string]bool // what was logged as failing (Measure only)

	// Of the last pass, for wait: how long it took, and what was free when it began
	// (freeKnown: that could be read). free is freeDisk but in tests.
	took      time.Duration
	freeAt    uint64
	freeKnown bool
	free      func(dir string) (uint64, error)
}

// NewDiskMeter measures for engine over rt every interval once Run is called. rt should
// have a connection of its own: a call that times out ends the connection.
func NewDiskMeter(engine *Engine, rt DiskRuntime, interval time.Duration, logger *slog.Logger) *DiskMeter {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	engine.diskMu.Lock()
	engine.diskMeasured = true
	engine.diskMu.Unlock()
	return &DiskMeter{engine: engine, rt: rt, interval: interval, logger: logger, failing: map[string]bool{}, free: freeDisk}
}

// Run measures until ctx ends.
func (m *DiskMeter) Run(ctx context.Context) {
	for ctx.Err() == nil {
		m.wait(ctx, m.Measure(ctx), diskWatchEvery)
	}
}

// Measure makes one pass and returns how long to rest after it. Not for concurrent use.
func (m *DiskMeter) Measure(ctx context.Context) (rest time.Duration) {
	began := time.Now() // the engine's clock may be a test's
	m.engine.diskMu.Lock()
	prev := m.engine.disk
	m.engine.diskAsked = false
	m.engine.diskMu.Unlock()
	free, err := m.free(m.engine.volumeRoot)
	m.freeAt, m.freeKnown = free, err == nil
	if prev == nil {
		prev = &diskSample{}
	}
	s := &diskSample{at: m.engine.now(), volumes: map[string]DiskReading{}, read: map[string]DiskReading{}}
	failed := map[string]string{}
	if s.layers, err = m.layers(ctx, s.at); err != nil {
		failed["container list"] = err.Error()
		s.noLayers = settle(prev.noLayers, DiskReading{Error: oneLine(err.Error())})
		s.layers = map[string]layerSample{}
		for id, l := range prev.layers {
			s.layers[id] = layerSample{l.container, DiskReading{Error: s.noLayers.Error}}
		}
	}
	for id, l := range s.layers {
		if l.Error != "" && err == nil {
			failed["writable layer of "+l.container] = l.Error
		}
		l.DiskReading = settle(prev.layers[id].DiskReading, l.DiskReading)
		s.layers[id] = l
	}
	entries, err := m.engine.readVolumeRoot()
	if err != nil {
		s.noVolumes = settle(prev.noVolumes, DiskReading{Error: oneLine(err.Error())})
		failed["volumes"] = s.noVolumes.Error
		for name, r := range prev.volumes {
			s.volumes[name] = settle(r, DiskReading{Error: s.noVolumes.Error})
		}
	}
	for _, ent := range entries {
		if _, deleted := deletedVolume(ent.Name()); !deleted && !validVolumeName(ent.Name()) {
			continue
		}
		r := DiskReading{At: m.engine.now()}
		if r.Bytes, err = scanVolume(ctx, m.engine.volumeRoot, ent.Name(), volumeScanLimit, volumeScanMemory); errors.Is(err, fs.ErrNotExist) {
			continue // deleted since
		} else if errors.Is(err, errNotDirectory) {
			r = DiskReading{Error: err.Error(), Failed: diskFailures} // no failure to look
			failed["volume "+ent.Name()] = r.Error
		} else if err != nil {
			r.Error = oneLine(err.Error())
			failed["volume "+ent.Name()] = r.Error
		}
		// The one before may be of an earlier volume of this name: volumeUse sees that.
		s.read[ent.Name()] = r
		s.volumes[ent.Name()] = settle(prev.volumes[ent.Name()], r)
	}
	m.took = time.Since(began)
	rest = max(m.interval, diskRest*m.took)
	if ctx.Err() != nil {
		return rest // the agent is stopping: this pass was cut short
	}
	// The next pass takes no longer than this unless something hangs.
	s.until = m.engine.now().Add(rest + time.Duration(len(s.volumes)+2)*volumeScanLimit)
	m.engine.diskMu.Lock()
	m.engine.disk = s
	watched := m.engine.diskWatched
	m.engine.diskMu.Unlock()
	if watched {
		m.engine.kick() // a container may have to be stopped, or can start again
	}

	failing := make(map[string]bool, len(failed))
	for what, why := range failed {
		if failing[what] = true; !m.failing[what] {
			m.logger.Warn("workload: disk use not fully measured", "what", what, "error", why)
		}
	}
	m.failing = failing
	return rest
}

// layers asks the runtime for the writable layer of each managed container. A container
// that it says nothing of is left out if there is no fault in that.
func (m *DiskMeter) layers(ctx context.Context, now time.Time) (map[string]layerSample, error) {
	managed := map[string]string{labelManaged: "true"}
	list, err := m.rt.ListContainers(ctx, &criapi.ListContainersRequest{Filter: &criapi.ContainerFilter{LabelSelector: managed}})
	if err != nil {
		return nil, fmt.Errorf("list containers: %w", err)
	}
	used := map[string]*criapi.FilesystemUsage{}
	resp, statsErr := m.rt.ListContainerStats(ctx, &criapi.ListContainerStatsRequest{Filter: &criapi.ContainerStatsFilter{LabelSelector: managed}})
	if statsErr == nil {
		for _, st := range resp.Stats {
			// containerd sends 0 bytes at time 0 for a layer that it has not measured.
			if w := st.WritableLayer; st.Attributes != nil && w != nil && w.UsedBytes != nil && w.Timestamp > 0 {
				used[st.Attributes.Id] = w
			}
		}
	}
	out := map[string]layerSample{}
	for _, c := range list.Containers {
		if c.Metadata == nil {
			continue
		}
		l := layerSample{container: c.Metadata.Name}
		w := used[c.Id]
		switch {
		case statsErr != nil:
			l.Error = oneLine("container stats: " + statsErr.Error())
		case w != nil && now.Sub(time.Unix(0, w.Timestamp)) > layerStale:
			l.Error = "the runtime has not measured the writable layer since " + time.Unix(0, w.Timestamp).UTC().Format(time.RFC3339)
		case w != nil:
			l.Bytes, l.At = w.UsedBytes.Value, time.Unix(0, w.Timestamp)
		case c.State == criapi.ContainerState_CONTAINER_RUNNING && now.Sub(time.Unix(0, c.CreatedAt)) > layerGrace:
			l.Error = "the runtime does not say how large the writable layer is"
		default:
			continue
		}
		out[c.Id] = l
	}
	return out, nil
}

// scanVolume adds up the blocks of the files in the directory name of volumeRoot, each
// file once however many names it has. With an error, what it returns is a lower bound.
//
// Containers write to the volume while this looks at it. So nothing is followed out of
// it: every directory is opened by a path that os.Root resolves below the volume, and
// must be the one that its parent listed; and nothing but directories is opened. What is
// on another filesystem mounted in it, or in a btrfs subvolume, is not counted, and an error.
func scanVolume(ctx context.Context, volumeRoot, name string, limit time.Duration, memory int) (bytes uint64, err error) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	parent, err := os.OpenRoot(volumeRoot)
	if err != nil {
		return 0, err
	}
	defer parent.Close()
	if fi, err := parent.Lstat(name); err != nil {
		return 0, err
	} else if !fi.IsDir() {
		return 0, errNotDirectory
	}
	root, err := parent.OpenRoot(name)
	if errors.Is(err, fs.ErrPermission) {
		return 0, errors.New("the agent may not read it")
	}
	if err != nil {
		return 0, err
	}
	defer root.Close()

	type dir struct {
		path string
		ino  uint64
	}
	const entryCost = 64 // of one remembered thing besides its path, about
	var (
		top      unix.Stat_t
		todo     []dir
		linked   = map[uint64]bool{}
		held     int
		closed   int   // directories that the agent may not look into
		foreign  int   // entries on another filesystem
		otherErr error // the first of any other kind
	)
	// look reads one directory. It returns an error only if the scan has to end.
	late := fmt.Errorf("not all of it was looked at within %s", limit)
	look := func(d dir) error {
		f, err := root.OpenFile(d.path, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NONBLOCK, 0)
		if err != nil {
			return err
		}
		defer f.Close()
		fd := int(f.Fd())
		var st unix.Stat_t
		if err := statAt(fd, "", &st, unix.AT_EMPTY_PATH); err != nil {
			return err
		}
		if d.path == "." {
			top = st
			bytes += uint64(st.Blocks) * 512
		} else if st.Dev != top.Dev || st.Ino != d.ino {
			return nil // replaced since it was listed
		}
		for {
			if ctx.Err() != nil {
				return late
			}
			names, err := f.Readdirnames(1024)
			for _, n := range names {
				if err := statAt(fd, n, &st, unix.AT_SYMLINK_NOFOLLOW); errors.Is(err, unix.ENOENT) {
					continue
				} else if err != nil {
					return err
				}
				if st.Dev != top.Dev {
					foreign++
					continue
				}
				isDir := st.Mode&unix.S_IFMT == unix.S_IFDIR
				if !isDir && st.Nlink > 1 {
					if linked[st.Ino] {
						continue
					}
					linked[st.Ino] = true
					held += entryCost
				}
				bytes += uint64(st.Blocks) * 512
				if isDir {
					sub := dir{path: n, ino: st.Ino}
					if d.path != "." {
						sub.path = d.path + "/" + n
					}
					todo = append(todo, sub)
					held += entryCost + len(sub.path)
				}
				if held > memory {
					return errScanMemory
				}
			}
			if errors.Is(err, io.EOF) {
				return nil
			}
			if err != nil {
				return err
			}
		}
	}
	todo = append(todo, dir{path: "."})
	for len(todo) > 0 {
		if ctx.Err() != nil {
			return bytes, late
		}
		d := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		if d.path != "." {
			held -= entryCost + len(d.path)
		}
		switch err := look(d); {
		case err == nil:
		case ctx.Err() != nil:
			return bytes, late // whatever err is
		case errors.Is(err, errScanMemory):
			return bytes, err
		case errors.Is(err, fs.ErrPermission):
			closed++
		case errors.Is(err, fs.ErrNotExist), errors.Is(err, unix.ENOTDIR), errors.Is(err, unix.ELOOP):
			// removed or replaced since it was listed
		case otherErr == nil:
			otherErr = err
		}
	}
	if otherErr != nil {
		// Not the path: a container chose it.
		if pe := (*fs.PathError)(nil); errors.As(otherErr, &pe) {
			otherErr = pe.Err
		}
		return bytes, fmt.Errorf("not all of it could be read: %w", otherErr)
	}
	if closed > 0 {
		return bytes, fmt.Errorf("the agent may not look into %d of its directories", closed)
	}
	if foreign > 0 {
		return bytes, fmt.Errorf("%d directories or files in it are on another filesystem or btrfs subvolume and not counted", foreign)
	}
	return bytes, nil
}

// statAt is how scanVolume looks at an open directory ("") and what is in it (a test
// changes a volume between the two, or puts something on another filesystem).
var statAt = unix.Fstatat

var errNotDirectory = errors.New("it is not a plain directory")

var errScanMemory = errors.New("it has too many directories or files with several names to look at all of it")

// diskNow is the last sample. why says why there is none that counts ("" with a nil
// sample: the first pass has not ended yet).
func (e *Engine) diskNow() (s *diskSample, why string) {
	e.diskMu.Lock()
	defer e.diskMu.Unlock()
	switch {
	case !e.diskMeasured:
		return nil, "the agent does not measure it (--disk-interval 0)"
	case e.disk == nil:
		return nil, ""
	case e.now().After(e.disk.until):
		return nil, "not measured since " + e.disk.at.UTC().Format(time.RFC3339)
	}
	return e.disk, ""
}

// layerUse is the writable layer of the container id.
func (e *Engine) layerUse(id string) DiskReading {
	s, why := e.diskNow()
	if s == nil {
		return noDisk(why)
	}
	if l, ok := s.layers[id]; ok {
		return l.DiskReading
	}
	return s.noLayers
}

// noDisk is the reading of everything while there is no sample. One that is missing for a
// reason has been for long.
func noDisk(why string) DiskReading {
	if why == "" {
		return DiskReading{}
	}
	return DiskReading{Error: why, Failed: diskFailures}
}

// volumeUse is the size of an entry of the volume root. found is false if the last pass
// did look and there was no such entry, although it is not a new one. Called with e.mu
// held.
func (e *Engine) volumeUse(entry string) (r DiskReading, found bool) {
	s, why := e.diskNow()
	if s == nil {
		return noDisk(why), true
	}
	r, ok := s.volumes[entry]
	seen := s.at
	if ok && !r.At.IsZero() {
		seen = r.At
	}
	switch {
	case e.volumeUses[entry].Created.After(seen): // that was an earlier volume of this name
		if now := s.read[entry]; !now.At.IsZero() && !e.volumeUses[entry].Created.After(now.At) {
			return now, true
		}
		return DiskReading{}, true
	case ok:
		return r, true
	}
	return s.noVolumes, s.noVolumes.Error != ""
}

// volumesUse is the size of each volume that spec mounts: also while a container of an
// earlier declaration still runs, which may mount others. made: there is a container of
// spec, so its volumes are there unless somebody removed them. Called with e.mu held.
func (e *Engine) volumesUse(spec Spec, made bool) []VolumeUse {
	vols, err := ParseVolumes(spec.Volumes)
	if err != nil {
		return nil // Validate refuses it
	}
	var out []VolumeUse
	at := map[string]int{}
	for _, v := range vols {
		if i, ok := at[v.Name]; ok { // mounted at two paths
			out[i].ReadOnly = out[i].ReadOnly && v.ReadOnly
			continue
		}
		at[v.Name] = len(out)
		r, found := e.volumeUse(v.Name)
		if !found {
			r.Error = "it is not on the node"
			if made {
				r.Failed = diskFailures
			}
		}
		out = append(out, VolumeUse{Name: v.Name, ReadOnly: v.ReadOnly, missing: !found, DiskReading: r})
	}
	return out
}

// diskProblem compares what a container uses with its limit: its writable layer and the
// whole of each volume that it can write to, also one it shares. nil = within the limit,
// none declared, or not all measured yet. What could not be measured is not taken to be
// within the limit, once that has lasted for diskFailures passes.
//
// It is made anew from the last sample each time it is asked for, so a raised limit or a
// new container is not judged by an earlier answer. So Since is when it was measured, not
// when it was first so, and Failures is always 1.
func diskProblem(limit uint64, running bool, layer DiskReading, vols []VolumeUse, now time.Time) *Problem {
	if limit == 0 {
		return nil
	}
	var used uint64
	var parts, unknown []string
	complete, since := true, now
	add := func(what string, r DiskReading) {
		if r.Error != "" && r.Failed >= diskFailures {
			unknown = append(unknown, what+": "+r.Error)
		}
		complete = complete && r.Error == "" && !r.At.IsZero()
		if !r.At.IsZero() {
			used += r.Bytes
			parts = append(parts, fmt.Sprintf("%s %d", what, r.Bytes))
			if r.At.Before(since) {
				since = r.At
			}
		}
	}
	add("writable layer", layer)
	for _, v := range vols {
		if !v.ReadOnly {
			add("volume "+v.Name, v.DiskReading)
		}
	}
	p := &Problem{Area: AreaDisk, Since: since, Failures: 1}
	switch {
	case used > limit:
		atLeast := ""
		if !complete {
			atLeast = "at least "
		}
		p.Reason = ReasonQuotaExceeded
		p.Message = oneLine(fmt.Sprintf("uses %s%d bytes of disk, disk_limit_bytes is %d (%s)", atLeast, used, limit, strings.Join(parts, ", ")))
	case len(unknown) > 0 && running:
		p.Reason = ReasonDiskUseUnknown
		p.Message = oneLine(fmt.Sprintf("cannot tell whether it is within disk_limit_bytes %d (%s)", limit, strings.Join(unknown, "; ")))
	default:
		return nil
	}
	return p
}

var (
	layerBytesDesc = usageDesc("writable_layer_bytes",
		"Disk that the container's changes to its root filesystem use. No series: not known (see writable_layer_measured).")
	layerMeasuredDesc = usageDesc("writable_layer_measured",
		"Whether the runtime said how large the container's writable layer is.")
	volumeBytesDesc = prometheus.NewDesc("ksdk_workload_volume_bytes",
		"Disk that the volume uses. A lower bound while volume_measured is 0.", []string{"volume"}, nil)
	volumeMeasuredDesc = prometheus.NewDesc("ksdk_workload_volume_measured",
		"Whether all of the volume could be looked at.", []string{"volume"}, nil)
	deletedVolumesDesc = prometheus.NewDesc("ksdk_workload_deleted_volumes",
		"Deleted volumes of which files are still on the node, those that are being removed included.", nil, nil)
	deletedVolumesBytesDesc = prometheus.NewDesc("ksdk_workload_deleted_volumes_bytes",
		"Disk that the files of deleted volumes use, as far as the agent could look at them.", nil, nil)
	diskSampledDesc = prometheus.NewDesc("ksdk_workload_disk_sampled",
		"Whether the last measurement of the disk use is recent. At 0 there are no series of writable layers and volumes.", nil, nil)
)

// Describe implements prometheus.Collector.
func (m *DiskMeter) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range []*prometheus.Desc{layerBytesDesc, layerMeasuredDesc, volumeBytesDesc, volumeMeasuredDesc, deletedVolumesDesc, deletedVolumesBytesDesc, diskSampledDesc} {
		ch <- d
	}
}

// Collect implements prometheus.Collector with the last sample.
func (m *DiskMeter) Collect(ch chan<- prometheus.Metric) {
	gauge := func(d *prometheus.Desc, v float64, labels ...string) {
		ch <- prometheus.MustNewConstMetric(d, prometheus.GaugeValue, v, labels...)
	}
	s, _ := m.engine.diskNow()
	if s == nil {
		gauge(diskSampledDesc, 0)
		return
	}
	gauge(diskSampledDesc, 1)
	report := func(bytes, measured *prometheus.Desc, name string, r DiskReading) {
		if !r.At.IsZero() {
			gauge(bytes, float64(r.Bytes), name)
		}
		if r.Error == "" {
			gauge(measured, 1, name)
		} else {
			gauge(measured, 0, name)
		}
	}
	byName := map[string]DiskReading{} // one series per name, as in UsageCollector
	for _, l := range s.layers {
		byName[l.container] = l.DiskReading
	}
	for name, r := range byName {
		report(layerBytesDesc, layerMeasuredDesc, name, r)
	}
	var deleted, deletedBytes float64
	for name, r := range s.volumes {
		if _, ok := deletedVolume(name); ok {
			deleted++
			deletedBytes += float64(r.Bytes)
		} else if validVolumeName(name) {
			report(volumeBytesDesc, volumeMeasuredDesc, name, r)
		}
	}
	if s.noVolumes.Error == "" {
		gauge(deletedVolumesDesc, deleted)
		gauge(deletedVolumesBytesDesc, deletedBytes)
	}
}

// diskState is the Engine's part of this file.
type diskState struct {
	diskMu       sync.Mutex  // taken after mu, never before it
	diskMeasured bool        // there is a DiskMeter
	disk         *diskSample // its last pass (nil = none yet); replaced, never changed
	// diskWatched: a desired container has DiskActionStop. diskHeadroom is the least that
	// one of those that run can still write before it is over its limit (diskhold.go).
	// diskAsked: a converge needs a measurement of after a declaration.
	diskWatched  bool
	diskHeadroom uint64
	diskAsked    bool

	// diskHolds are the containers that do not run because of their disk use, by name,
	// kept in the file diskHoldRecord ("" = none); diskHoldsDirty: the file is behind.
	// diskHoldsErr is why it could not be written ("" = it was), diskHoldsLost that it could
	// not be read, until the end of the first converge. All below is guarded by mu, not diskMu.
	diskHolds      map[string]*diskHold
	diskHoldsDirty bool
	diskHoldRecord string
	diskHoldsErr   string
	diskHoldsLost  bool
	// diskDeclared and diskStops are by the container's name; diskAwaited is diskAsked as
	// the converge that runs finds it.
	diskDeclared map[string]diskDeclared
	diskAwaited  bool
	// diskRoom is what a container of an earlier declaration, which runs on because the
	// volumes of the new one are too large, can still write itself. For one converge.
	diskRoom map[string]uint64
	// diskWaits are those that do not start before the next pass (StartReady).
	diskWaits  map[string]bool
	diskStops  map[string]*diskStop
	diskStopWG sync.WaitGroup // the stops that run; only tests wait for them
	stopper    Stopper
}

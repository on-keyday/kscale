package workload

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/on-keyday/kscale/internal/privfile"
	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
	"golang.org/x/sys/unix"
)

// What the engine does for DiskActionStop. A container that uses more than its
// DiskLimitBytes is stopped, and held: it stays there, exited, and nothing is created in
// its place. That frees nothing, but it writes no more. To recreate it, as its restart
// policy would, empties its writable layer and lets it fill that again.
//
//   - A hold ends when what counts is within the limit again: the volumes, and the writable
//     layer of the container that was stopped, which only goes with the container.
//   - So one that was stopped for its writable layer needs somebody's decision. An apply of
//     the declaration (a new Revision) is that: from then on only the volumes count, as the
//     next container begins with an empty layer. Likewise another container (spec hash): the
//     hold of the old one then only says why that does not run, until it is replaced.
//   - What cannot all be measured does not end a hold: a size that is only known in part
//     would start and stop the container in turns. An apply ends it there too.
//   - After it the restart policy goes on, with its backoff: a container with restart
//     "never" is not started again.
//   - Without a measurement nothing is stopped: neither before the agent's first pass, nor
//     what it may not look into (ReasonDiskUseUnknown). Nor is it by a measurement from
//     before the declaration, which may be of files that were deleted to be within it: the
//     next pass comes early then (awaitDisk).
//   - A container of an earlier declaration is stopped for what it can write to itself, not
//     for the volumes that only the new one has. If those are over the limit, it runs on,
//     and is not replaced until they are within it.
//   - The stop is not waited for under the engine's lock: it takes up to the stop_timeout.
//
// It needs nothing but the runtime. A quota of the filesystem, or a program that refuses
// the writes, would be exact, and take privileges and node settings that an agent does not
// have. So between two passes a container can write more than its limit; wait shortens that.

const (
	// diskWatchEvery is how often the free space is looked at between two passes, while
	// there is a container with DiskActionStop.
	diskWatchEvery = 5 * time.Second
	// diskWatchStep is the least loss of free space that begins the next pass early.
	diskWatchStep = 64 << 20
	// diskHoldSpare is the size of the record of the holds, some 80 of them, and of the file
	// kept beside it for the next one: it is written when a container has filled the disk.
	diskHoldSpare = 16 << 10
)

// diskHold is why the container of one name does not run.
type diskHold struct {
	Since time.Time `json:"since"`
	// Hash and Revision are what was held: the spec hash of the container that was
	// stopped, or of the one that was not created, and the declaration's revision.
	Hash     string `json:"hash"`
	Revision uint64 `json:"revision,omitempty"`
	// ContainerID is the container that was stopped, and Layer its writable layer then:
	// the runtime may not measure one that does not run. 0 = it does not count.
	ContainerID string `json:"container_id,omitempty"`
	Layer       uint64 `json:"layer,omitempty"`
	// Unknown: the record could not be read, and ContainerID was found exited. It may have
	// been stopped for its writable layer, so only an apply starts it.
	Unknown bool `json:"unknown,omitempty"`

	saved bool // the record has it
}

// diskStop is a stop that runs, or the last one of the container id, which failed.
type diskStop struct {
	id      string
	running bool
	err     error // of the last one that ended
}

// diskDeclared is when the engine first saw a declaration with DiskActionStop.
type diskDeclared struct {
	revision, limit uint64
	at              time.Time
}

// Stopper stops the containers that use too much disk. *cri.CRI satisfies it.
type Stopper interface {
	StopContainer(context.Context, *criapi.StopContainerRequest) (*criapi.StopContainerResponse, error)
}

// WithStopper has them stopped over s, not over the engine's runtime: that takes as long as
// the stop_timeout, and a call that times out ends the connection for the others on it.
func WithStopper(s Stopper) Option { return func(e *Engine) { e.stopper = s } }

// diskCount is what counts against a limit.
type diskCount struct {
	used, volumes uint64 // volumes: without the writable layer
	parts         []string
	complete      bool // all volumes could be measured
}

// countDisk counts the volumes that spec can write to, those that only accepts (nil = all),
// and layer. Called with e.mu held.
func (e *Engine) countDisk(spec Spec, layer uint64, only func(VolumeUse) bool) diskCount {
	c := diskCount{complete: true}
	if layer > 0 {
		c.parts = append(c.parts, fmt.Sprintf("writable layer %d", layer))
	}
	for _, v := range e.volumesUse(spec, true) {
		if v.ReadOnly || v.missing || only != nil && !only(v) {
			continue
		}
		c.complete = c.complete && v.Error == "" && !v.At.IsZero()
		if !v.At.IsZero() {
			c.volumes += v.Bytes
			c.parts = append(c.parts, fmt.Sprintf("volume %s %d", v.Name, v.Bytes))
		}
	}
	c.used = c.volumes + layer
	return c
}

// heldLayer is the writable layer that still counts for a container that does not run.
func (h *diskHold) heldLayer(spec Spec, ctr *criapi.Container) uint64 {
	if h == nil || ctr == nil || ctr.Id != h.ContainerID || !h.of(spec) {
		return 0
	}
	return h.Layer
}

// of reports whether spec is the declaration that was held, not applied since.
func (h *diskHold) of(spec Spec) bool {
	return h.Revision == spec.Revision && h.Hash == specHash(spec)
}

// holds reports whether h is about ctr (nil = there is none), not one that ctr replaced.
func (h *diskHold) holds(ctr *criapi.Container) bool {
	return h != nil && (h.ContainerID == "" || ctr != nil && ctr.Id == h.ContainerID)
}

// stoppingForDisk reports whether ctr, which runs, is being stopped, or was and is not known
// to be within its limit. Not by a hold alone under an agent that has no measurement and will
// have none soon: that lets it run. Called with e.mu held.
func (e *Engine) stoppingForDisk(name string, ctr *criapi.Container) bool {
	if st := e.diskStops[name]; st != nil && st.id == ctr.Id {
		return true
	}
	h := e.diskHolds[name]
	s, why := e.diskNow()
	return h != nil && h.ContainerID == ctr.Id && (s != nil || why == "")
}

// endedJob reports whether ctr is spec's, has ended, and is not started again.
func endedJob(spec Spec, ctr *criapi.Container) bool {
	return ctr != nil && ctr.State == criapi.ContainerState_CONTAINER_EXITED && spec.Restart != "always" && ctr.Labels[labelSpecHash] == specHash(spec)
}

// diskSince is when the engine first saw spec, which has DiskActionStop: what was measured
// before that stops nothing. Called with e.mu held.
func (e *Engine) diskSince(spec Spec) time.Time {
	d, now := e.diskDeclared[spec.Name], e.now()
	// The runtime's sizes have the time of the wall clock alone. Once that was set back they
	// would all be from before the declaration, which the monotonic clock does not show:
	// Round(0) leaves it out.
	setBack := d.at.Round(0).After(now.Round(0))
	if d.at.IsZero() || d.revision != spec.Revision || d.limit != spec.DiskLimitBytes || setBack {
		d = diskDeclared{revision: spec.Revision, limit: spec.DiskLimitBytes, at: now}
		e.diskDeclared[spec.Name] = d
	}
	return d.at
}

// awaitDisk has the next pass begin early, and reports so, if what is over spec's limit was
// not measured since. layer is 0 if that is too old. Called with e.mu held.
func (e *Engine) awaitDisk(spec Spec, layer uint64, since time.Time) bool {
	fresh := e.countDisk(spec, layer, func(v VolumeUse) bool { return !v.At.Before(since) })
	if fresh.used > spec.DiskLimitBytes {
		return false
	}
	e.diskAwaited = true
	return true
}

// volumesWritten are the volumes that the container id can write to.
func (e *Engine) volumesWritten(ctx context.Context, id string) (map[string]bool, error) {
	st, err := e.containerStatus(ctx, id)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, m := range st.Mounts {
		if dir, name := filepath.Split(m.HostPath); !m.Readonly && filepath.Clean(dir) == filepath.Clean(e.volumeRoot) {
			out[name] = true
		}
	}
	return out, nil
}

// stopForDisk begins to stop the container id of name, and returns why the last try failed
// (nil = there was none). Called with e.mu held.
func (e *Engine) stopForDisk(name, id string, timeout int64) error {
	st := &diskStop{id: id, running: true}
	if last := e.diskStops[name]; last != nil && last.id == id {
		st.err = last.err
	}
	last := st.err
	e.diskStops[name] = st
	e.diskStopWG.Add(1)
	go func() {
		defer e.diskStopWG.Done()
		_, err := e.stopper.StopContainer(context.Background(), &criapi.StopContainerRequest{ContainerId: id, Timeout: timeout})
		if err != nil {
			err = failedStep(ReasonStopFailed, fmt.Errorf("stop for its disk use: %w", err))
			e.logger.Warn("workload: container over its disk limit not stopped", "name", name, "container_id", id, "error", err)
		}
		e.mu.Lock()
		st.running, st.err = false, err
		if err == nil && e.diskStops[name] == st {
			delete(e.diskStops, name)
		}
		e.mu.Unlock()
		if err == nil {
			e.kick() // else the next converge tries again
		}
	}()
	return last
}

// holdForDisk stops ctr, the container of spec's name (nil = none), if it uses too much
// disk and spec says to, and reports whether spec is not to run now. Called with e.mu held,
// in place of ensure if it is held.
func (e *Engine) holdForDisk(ctx context.Context, spec Spec, ctr *criapi.Container) (held bool, err error) {
	name := spec.Name
	if st := e.diskStops[name]; st != nil && st.running && ctr != nil && ctr.Id == st.id {
		return true, st.err // whatever is declared by now, it ends
	}
	delete(e.diskWaits, name)
	h := e.diskHolds[name]
	drop := func() {
		if h != nil {
			delete(e.diskHolds, name)
			e.diskHoldsDirty = true
			e.logger.Info("workload: container no longer held for its disk use", "name", name)
		}
	}
	if spec.DiskLimitAction != DiskActionStop || spec.Validate() != nil {
		delete(e.diskDeclared, name)
		drop()
		return false, nil
	}
	since := e.diskSince(spec)
	if h == nil && e.diskHoldsLost && ctr != nil && ctr.State == criapi.ContainerState_CONTAINER_EXITED && ctr.Labels[labelSpecHash] == specHash(spec) && !endedJob(spec, ctr) {
		e.logger.Warn("workload: container not started again: it may have been stopped for its disk use, and the record of that cannot be read", "name", name, "container_id", ctr.Id)
		e.diskHolds[name] = &diskHold{Since: e.now(), Hash: specHash(spec), Revision: spec.Revision, ContainerID: ctr.Id, Unknown: true}
		e.diskHoldsDirty = true
		return true, nil
	}
	e.diskMu.Lock()
	measured := e.diskMeasured
	e.diskMu.Unlock()
	if h == nil && !measured {
		return false, nil // but what is held stays so: it is not known to be within the limit
	}
	if h != nil && h.ContainerID != "" && ctr == nil {
		// Somebody removed the container, and its writable layer with it.
		h.ContainerID, h.Layer, h.Unknown = "", 0, false
		e.diskHoldsDirty = true
	}

	// UNKNOWN: its process may still be there, and write.
	if ctr != nil && (ctr.State == criapi.ContainerState_CONTAINER_RUNNING || ctr.State == criapi.ContainerState_CONTAINER_UNKNOWN) {
		runs := ctr.State == criapi.ContainerState_CONTAINER_RUNNING
		read := e.layerUse(ctr.Id)
		layer, fresh := read.Bytes, uint64(0)                  // 0 if not known; fresh: if measured since
		if !read.At.Before(since) && !read.At.After(e.now()) { // after: from before the clock was set back
			fresh = layer
		}
		if !runs {
			held := h.heldLayer(spec, ctr)
			layer, fresh = max(layer, held), max(fresh, held)
		}
		if s, _ := e.diskNow(); s == nil && h != nil && h.ContainerID == ctr.Id {
			// Its stop failed, or the agent ended in it. Without a measurement it is not
			// known to be within the limit: should it end now, it is still held.
			return false, nil
		}
		c := e.countDisk(spec, layer, nil)
		if c.used <= spec.DiskLimitBytes {
			drop() // a stop that failed, and is no longer needed
			return false, nil
		}
		other := ctr.Labels[labelSpecHash] != specHash(spec)
		if other && c.volumes <= spec.DiskLimitBytes {
			if ok, _ := e.creatable(ctx, spec); ok {
				return false, nil // ensure replaces it now, and its writable layer goes
			}
		}
		var writes map[string]bool // what one of an earlier declaration can write to
		if other {
			if writes, err = e.volumesWritten(ctx, ctr.Id); err != nil {
				return true, failedStep(ReasonStatusFailed, err)
			}
		}
		awaited := e.awaitDisk(spec, fresh, since)
		c = e.countDisk(spec, fresh, func(v VolumeUse) bool { return !v.At.Before(since) && (!other || writes[v.Name]) })
		if c.used <= spec.DiskLimitBytes {
			switch {
			case !runs && awaited:
				return true, nil // ensure would replace it, and its writable layer would go
			case other && e.countDisk(spec, 0, nil).volumes > spec.DiskLimitBytes:
				// Nothing is created on such volumes, so what runs is not taken down.
				used := e.countDisk(spec, layer, func(v VolumeUse) bool { return writes[v.Name] }).used
				e.diskRoom[name] = spec.DiskLimitBytes - min(used, spec.DiskLimitBytes)
				if used <= spec.DiskLimitBytes {
					drop() // a stop that failed, for an earlier limit
				}
				if runs {
					err = e.syncLimits(ctx, spec, ctr.Id)
				}
				return true, err
			}
			return false, nil
		}
		began := e.now()
		if h != nil && h.ContainerID == ctr.Id {
			began = h.Since
		} else {
			e.logger.Warn("workload: container uses more disk than its limit; stopping it", "name", name, "container_id", ctr.Id,
				"used", c.used, "limit", spec.DiskLimitBytes, "parts", strings.Join(c.parts, ", "))
		}
		// Saved before the stop: an agent that ends in between must not recreate it. If that
		// fails it is stopped all the same, as it is what fills the disk (diskHoldProblem
		// says so, and every converge tries again).
		// Layer is what was last known, also if that is from before the declaration: too much
		// asks for an apply, too little would have the layer lost without one.
		e.diskHolds[name] = &diskHold{Since: began, Hash: ctr.Labels[labelSpecHash], Revision: spec.Revision, ContainerID: ctr.Id, Layer: layer}
		e.diskHoldsDirty = true
		e.saveDiskHolds()
		return true, e.stopForDisk(name, ctr.Id, stopTimeout(spec))
	}

	if s, why := e.diskNow(); h != nil && s == nil && why == "" {
		return true, nil // held by an earlier agent, and this one has not measured yet
	}
	c := e.countDisk(spec, h.heldLayer(spec, ctr), nil)
	awaited := c.volumes > spec.DiskLimitBytes && e.awaitDisk(spec, 0, since)
	if h != nil && ctr != nil && ctr.Id == h.ContainerID && ctr.Labels[labelSpecHash] != specHash(spec) && c.used <= spec.DiskLimitBytes {
		return false, nil // stopped, but ensure may replace it, and its hold goes with it
	}
	if c.used <= spec.DiskLimitBytes && (h == nil || !h.of(spec) || c.complete && !h.Unknown) {
		drop()
		return false, nil
	}
	if h != nil && h.of(spec) {
		e.clearProblem(name, AreaPodNetwork) // it does not wait for that
		return true, nil
	}
	if h == nil && endedJob(spec, ctr) {
		return false, nil // it ended by itself, and ensure leaves it alone
	}
	if awaited {
		// Not created before the next pass, but no hold: that could outlast a volume that is
		// within the limit by now, if not all of it can be measured.
		e.diskWaits[name] = true
		e.clearProblem(name, AreaPodNetwork)
		return true, nil
	}
	began := e.now()
	if h != nil {
		began = h.Since
	} else {
		e.logger.Warn("workload: container not started: its volumes use more disk than its limit", "name", name,
			"used", c.used, "limit", spec.DiskLimitBytes, "parts", strings.Join(c.parts, ", "))
	}
	e.diskHolds[name] = &diskHold{Since: began, Hash: specHash(spec), Revision: spec.Revision}
	e.diskHoldsDirty = true
	e.clearProblem(name, AreaPodNetwork)
	return true, nil
}

// diskHoldProblem says why the container of spec does not run, nil if that is not for its
// disk use. ctr is what the runtime has for it. Called with e.mu held.
func (e *Engine) diskHoldProblem(spec Spec, ctr *criapi.Container) *Problem {
	h := e.diskHolds[spec.Name]
	if spec.DiskLimitAction != DiskActionStop {
		return nil
	}
	if ctr != nil && ctr.State == criapi.ContainerState_CONTAINER_RUNNING {
		if ctr.Labels[labelSpecHash] == specHash(spec) || e.diskStops[spec.Name] != nil {
			return nil
		}
		p := diskProblem(spec.DiskLimitBytes, true, DiskReading{}, e.volumesUse(spec, true), e.now())
		if p == nil || p.Reason != ReasonQuotaExceeded {
			return nil
		}
		p.Message = oneLine("the container of an earlier declaration runs on: the declared one " + p.Message + ", and is created when its volumes are within the limit (disk_limit_action stop)")
		return p
	}
	if !h.holds(ctr) {
		return nil
	}
	c := e.countDisk(spec, h.heldLayer(spec, ctr), nil)
	next := "it starts again when they are within the limit"
	switch {
	case endedJob(spec, ctr):
		next = "it is not started again (restart never)"
	case h.Unknown && h.of(spec):
		next = "it may have been stopped for that, but the record of it could not be read: apply it again to start it with an empty writable layer"
	case c.volumes > spec.DiskLimitBytes:
		next = "it starts again when its volumes are within the limit"
	case ctr != nil && ctr.Labels[labelSpecHash] != specHash(spec):
		next = "it was stopped for its writable layer or its volumes, and its replacement starts once that can be created"
	case c.used > spec.DiskLimitBytes:
		next = "apply it again to start it with an empty writable layer"
	case !c.complete:
		next = "not all of it could be measured: apply it again to start it all the same"
	}
	if h.ContainerID != "" && !h.saved && e.diskHoldsErr != "" {
		next += "; if the agent ends before it can write that down, the next one starts the container again with an empty writable layer: " + e.diskHoldsErr
	}
	return &Problem{Area: AreaDisk, Reason: ReasonStoppedForDisk, Since: h.Since, Failures: 1,
		Message: oneLine(fmt.Sprintf("does not run (disk_limit_action stop): uses %d bytes of disk, disk_limit_bytes is %d (%s); %s",
			c.used, spec.DiskLimitBytes, strings.Join(c.parts, ", "), next))}
}

// finishDiskHolds forgets the holds of what is no longer desired, writes the record, and
// tells the DiskMeter what to watch. ctrs is what there was when the converge began.
// Called with e.mu held at its end.
func (e *Engine) finishDiskHolds(ctrs map[string]*criapi.Container) {
	for name := range e.diskHolds {
		if _, ok := e.desired[name]; !ok {
			delete(e.diskHolds, name)
			e.diskHoldsDirty = true
		}
	}
	for name := range e.diskDeclared {
		if _, ok := e.desired[name]; !ok {
			delete(e.diskDeclared, name)
			delete(e.diskWaits, name)
		}
	}
	for name, st := range e.diskStops {
		if !st.running && e.diskHolds[name] == nil {
			delete(e.diskStops, name)
		}
	}
	e.saveDiskHolds()
	e.diskHoldsLost = false // what exits from now on, this agent has seen

	watched, headroom := false, uint64(math.MaxUint64)
	s, _ := e.diskNow()
	for name, spec := range e.desired {
		if spec.DiskLimitAction != DiskActionStop {
			continue
		}
		watched = true
		if e.diskHolds[name] != nil || endedJob(e.effective(spec), ctrs[name]) {
			continue
		}
		used := e.countDisk(e.effective(spec), 0, nil).used
		if used > spec.DiskLimitBytes {
			// The next pass is asked for (awaitDisk), or an earlier container runs on.
			if room, ok := e.diskRoom[name]; ok {
				headroom = min(headroom, room)
			}
			continue
		}
		if s != nil {
			for _, l := range s.layers { // of its container, or of one it replaced
				if l.container == name {
					used += l.Bytes
				}
			}
		}
		headroom = min(headroom, spec.DiskLimitBytes-min(used, spec.DiskLimitBytes))
	}
	e.diskMu.Lock()
	e.diskWatched, e.diskHeadroom, e.diskAsked = watched, headroom, e.diskAwaited
	e.diskMu.Unlock()
	e.diskAwaited = false
	clear(e.diskRoom)
	// Without the spare file only a full disk is a problem, and that is reported then.
	if watched && e.diskHoldRecord != "" && privfile.KeepSpare(e.diskHoldRecord, diskHoldSpare) == nil {
		// A record of the full size as well, or the two could not be swapped more than once.
		if fi, err := os.Lstat(e.diskHoldRecord); err != nil || fi.Size() < diskHoldSpare {
			e.diskHoldsDirty = true
			e.saveDiskHolds()
		}
	}
}

// WithDiskHoldRecord keeps the holds in the file at path, over an agent restart: without
// it a container that was stopped for its writable layer is recreated by the next agent.
func WithDiskHoldRecord(path string) Option {
	return func(e *Engine) {
		e.diskHoldRecord = path
		privfile.RemoveTemps(path)
		holds, err := readDiskHolds(path)
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				e.logger.Warn("workload: record of the containers stopped for their disk use not used; those with disk_limit_action stop that do not run are not started before they are applied again", "error", err)
				e.diskHoldsLost = true
				e.diskHoldsDirty = true // written anew by the first converge, or the next agent finds it again
			}
			return
		}
		e.diskHolds = holds
	}
}

func readDiskHolds(path string) (map[string]*diskHold, error) {
	f, err := privfile.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	read := map[string]*diskHold{}
	if err := json.NewDecoder(f).Decode(&read); err != nil {
		return nil, fmt.Errorf("decode %s: %w", path, err)
	}
	holds := map[string]*diskHold{} // also for "null", as the file or as an entry
	for name, h := range read {
		if h != nil {
			h.saved = true
			holds[name] = h
		}
	}
	return holds, nil
}

// writeHoldRecord is replaced by tests: a disk that is full.
var writeHoldRecord = privfile.WriteDurable

func (e *Engine) saveDiskHolds() {
	if !e.diskHoldsDirty {
		return
	}
	if e.diskHoldRecord != "" {
		data, err := json.MarshalIndent(e.diskHolds, "", "  ")
		if err == nil {
			data = append(data, bytes.Repeat([]byte("\n"), max(0, diskHoldSpare-len(data)))...)
			if err = writeHoldRecord(e.diskHoldRecord, data, 0o600); err != nil {
				if privfile.WriteSpare(e.diskHoldRecord, data, 0o600) == nil {
					err = nil
				}
			}
		}
		if err != nil {
			// Still dirty: the next converge writes it again.
			e.logger.Error("workload: record of the containers stopped for their disk use", "path", e.diskHoldRecord, "error", err)
			e.diskHoldsErr = err.Error()
			return
		}
	}
	for _, h := range e.diskHolds {
		h.saved = true
	}
	e.diskHoldsDirty, e.diskHoldsErr = false, ""
}

// wait returns after rest, or earlier if the filesystem of the volumes has lost so much
// space since the last pass began that a container with DiskActionStop may be over its limit,
// or if a converge waits for a new measurement (awaitDisk).
// Others write there too, so not before it has rested for as long as that pass took. every
// is diskWatchEvery but in tests.
func (m *DiskMeter) wait(ctx context.Context, rest, every time.Duration) {
	began := time.Now()
	t := time.NewTimer(rest)
	defer t.Stop()
	look := time.NewTicker(every)
	defer look.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			return
		case <-look.C:
		}
		if time.Since(began) >= m.took && m.mayBeOver() {
			return
		}
	}
}

func (m *DiskMeter) mayBeOver() bool {
	m.engine.diskMu.Lock()
	watched, headroom, asked := m.engine.diskWatched, m.engine.diskHeadroom, m.engine.diskAsked
	m.engine.diskMu.Unlock()
	if asked {
		return true
	}
	if !watched || !m.freeKnown {
		return false
	}
	now, err := m.free(m.engine.volumeRoot)
	return err == nil && now < m.freeAt && m.freeAt-now >= max(headroom, diskWatchStep)
}

// freeDisk is how many bytes are free on the filesystem of dir.
func freeDisk(dir string) (uint64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return 0, err
	}
	return st.Bfree * uint64(st.Bsize), nil
}

const (
	// diskUsersReported is how many LargestDiskUsers names, diskUserMin the least that
	// one of them uses.
	diskUsersReported = 3
	diskUserMin       = 100 << 20
)

// nodeRoot is the filesystem that the node reports the free space of (stat.HostRealtimeStat).
const nodeRoot = "/"

// LargestDiskUsers names the volumes and writable layers that use the most disk, for the
// control plane's alert about a disk that is nearly full; nil if nothing much is known. The
// alert is about the root filesystem, so volumes on another one are left out. Where the
// runtime keeps the writable layers the agent does not know: they are always in.
func (e *Engine) LargestDiskUsers() *pbstat.DiskUseStat {
	s, _ := e.diskNow()
	if s == nil {
		return nil
	}
	type user struct {
		name  string
		bytes uint64
	}
	var users []user
	for _, l := range s.layers {
		users = append(users, user{"container " + l.container, l.Bytes})
	}
	if sameFilesystem(nodeRoot, e.volumeRoot) {
		for name, r := range s.volumes {
			if vol, deleted := deletedVolume(name); deleted {
				users = append(users, user{"deleted volume " + vol, r.Bytes})
			} else {
				users = append(users, user{"volume " + name, r.Bytes})
			}
		}
	}
	users = slices.DeleteFunc(users, func(u user) bool { return u.bytes < diskUserMin })
	if len(users) == 0 {
		return nil
	}
	slices.SortFunc(users, func(a, b user) int {
		return cmp.Or(cmp.Compare(b.bytes, a.bytes), strings.Compare(a.name, b.name))
	})
	st := &pbstat.DiskUseStat{}
	for _, u := range users[:min(len(users), diskUsersReported)] {
		st.DiskUsers = append(st.DiskUsers, u.name)
		st.DiskUserBytes = append(st.DiskUserBytes, u.bytes)
	}
	return st
}

// sameFilesystem reports whether a and b share their free space. Not by the device number,
// which differs between the subvolumes of one btrfs. True if it cannot be told.
func sameFilesystem(a, b string) bool {
	var x, y unix.Statfs_t
	if unix.Statfs(a, &x) != nil || unix.Statfs(b, &y) != nil {
		return true
	}
	return x.Type == y.Type && x.Blocks == y.Blocks
}

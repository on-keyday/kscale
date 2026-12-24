package workload

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/on-keyday/kscale/internal/privfile"
	"github.com/on-keyday/kscale/internal/safe"
	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
	"golang.org/x/sys/unix"
)

// What volumes there are on the node, and the deletion of one
// (docs/container-volumes.md). Nothing here deletes a volume by itself: a declaration
// can be gone by mistake, and the data would be too.
//
// DeleteVolume first renames the directory, under the engine's lock, to a name that no
// volume can have:
//
//	<volume root>/.deleted-<name>.<random>
//
// From then on the volume does not exist, whatever becomes of its files. Those are
// removed without the lock, as there may be many. Some may stay: an agent that is not
// root cannot empty a directory that a container's user made. They are listed, and
// reported (Leftovers), until DeleteVolume is called for that directory, the next agent
// has more luck (ResumeRemovals) or somebody removes it on the node.

const deletedPrefix = ".deleted-"

// VolumeDeleteLimit is the time from its permit after which a DeleteVolume that has not
// deleted the volume will not. The control plane waits longer (service/container/volumes.go).
const VolumeDeleteLimit = 25 * time.Second

// volumeDetachWait is how long after its permit was made DeleteVolume may rename the
// volume, the way of the request, the wait for the engine's lock and the runtime's answers
// included; then it waits volumeDeleteWait for the files to be removed (tests change both).
var (
	volumeDetachWait = 10 * time.Second
	volumeDeleteWait = VolumeDeleteLimit - volumeDetachWait
)

// volumeMountinfo is where unmounted reads the mounts (a test replaces it).
var volumeMountinfo = mountinfoPath

// removeAll is os.RemoveAll, which does not follow symlinks (a test replaces it).
var removeAll = os.RemoveAll

// VolumeStatus is one volume on the node, or what is left of a deleted one.
type VolumeStatus struct {
	Name string
	// UsedBy is what keeps DeleteVolume from deleting it (volumeUsers).
	UsedBy []string
	// LastContainer is the container it was last given to, created at LastGiven, and
	// Created when the agent made the directory. Zero = not known.
	LastContainer      string
	LastGiven, Created time.Time
	Problem            string // why it cannot be mounted
	// Use is its size, or that of the files that are left of it, as last measured.
	Use DiskReading
	// Leftover is where files of the deleted volume Name are ("" = this one is not
	// deleted); they are being removed (Deleting), or DeleteError says why the last
	// attempt left some ("" = an agent that stopped in between).
	Leftover    string
	Deleting    bool
	DeleteError string
}

// VolumeNames returns the distinct volumes that a container's volumes and env_files
// refer to, in first-reference order. Malformed entries are skipped (Validate refuses
// them).
func VolumeNames(volumes, envFiles []string) []string {
	var out []string
	add := func(name string) {
		if !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	for _, v := range volumes {
		if p, err := ParseVolumes([]string{v}); err == nil {
			add(p[0].Name)
		}
	}
	for _, r := range envFiles {
		if p, err := ParseEnvFiles([]string{r}); err == nil {
			add(p[0].Volume)
		}
	}
	return out
}

// volumeUsers is what uses each volume: the desired containers, the declarations they
// may go back to (rollout.go), and whatever container of the runtime has it mounted, be
// it one that could not be removed or none of the agent's. An error means that the
// answer would not be complete. Called with e.mu held.
func (e *Engine) volumeUsers(ctx context.Context) (map[string][]string, error) {
	users := map[string][]string{}
	add := func(vol, who string) {
		if !slices.Contains(users[vol], who) {
			users[vol] = append(users[vol], who)
		}
	}
	for name, s := range e.desired {
		for _, v := range VolumeNames(s.Volumes, s.EnvFiles) {
			add(v, name)
		}
	}
	for name, r := range e.rollouts {
		if _, ok := e.desired[name]; !ok || r.good == nil {
			continue
		}
		for _, v := range VolumeNames(r.good.Volumes, r.good.EnvFiles) {
			if !slices.Contains(users[v], name) {
				add(v, name+" (its last healthy declaration)")
			}
		}
	}
	list, err := e.rt.ListContainers(ctx, &criapi.ListContainersRequest{})
	if err != nil {
		return nil, fmt.Errorf("list containers: %w", err)
	}
	for _, c := range list.Containers {
		resp, err := e.rt.ContainerStatus(ctx, &criapi.ContainerStatusRequest{ContainerId: c.Id})
		if err != nil {
			if e.containerGone(ctx, c.Id) {
				continue // one that is not the agent's, removed since
			}
			return nil, fmt.Errorf("status of container %s: %w", c.Id, err)
		}
		if resp.Status == nil {
			return nil, fmt.Errorf("status of container %s: empty", c.Id)
		}
		name := c.Id
		if c.Metadata != nil && c.Metadata.Name != "" {
			name = c.Metadata.Name
		}
		for _, m := range resp.Status.Mounts {
			vol := e.volumeOfPath(m.HostPath)
			if vol == "" {
				continue
			}
			if c.Labels[labelManaged] != "true" || !slices.Contains(users[vol], name) {
				add(vol, name+" (has it mounted)")
			}
		}
	}
	for _, u := range users {
		slices.Sort(u)
	}
	return users, nil
}

// volumeOfPath is the volume that the host path is or lies in ("" = none). What is not
// the agent's may reach the volume root by another path, through a symlink.
func (e *Engine) volumeOfPath(path string) string {
	cut := func(path, root string) string {
		rel, ok := strings.CutPrefix(path, root+"/")
		if !ok {
			return ""
		}
		vol, _, _ := strings.Cut(rel, "/")
		return vol
	}
	if vol := cut(filepath.Clean(path), e.volumeRoot); vol != "" {
		return vol
	}
	root, err := filepath.EvalSymlinks(e.volumeRoot)
	if err != nil {
		return ""
	}
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real
	}
	return cut(filepath.Clean(path), root)
}

// containerGone reports whether the runtime is sure to have no container id.
func (e *Engine) containerGone(ctx context.Context, id string) bool {
	list, err := e.rt.ListContainers(ctx, &criapi.ListContainersRequest{})
	return err == nil && !slices.ContainsFunc(list.Containers, func(c *criapi.Container) bool { return c.Id == id })
}

// readVolumeRoot lists the volume root; one that is not there yet is empty.
func (e *Engine) readVolumeRoot() ([]fs.DirEntry, error) {
	fi, err := os.Lstat(e.volumeRoot)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("volume root: %w", err)
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("volume root %s is not a plain directory", e.volumeRoot)
	}
	entries, err := os.ReadDir(e.volumeRoot)
	if err != nil {
		return nil, fmt.Errorf("volume root: %w", err)
	}
	return entries, nil
}

// deletedVolume is the name of the volume that the entry of the volume root was.
func deletedVolume(entry string) (string, bool) {
	rest, ok := strings.CutPrefix(entry, deletedPrefix)
	i := strings.LastIndexByte(rest, '.')
	if !ok || i < 0 || !validVolumeName(rest[:i]) {
		return "", false
	}
	return rest[:i], true
}

// Volumes lists the volumes on the node by name, those that no container uses
// included, and what is left of deleted ones. Anything else in the volume root is left out.
func (e *Engine) Volumes(ctx context.Context) ([]VolumeStatus, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	// Before the directory: a removal that ends in between would look like one that
	// nobody goes on with.
	e.removalMu.Lock()
	removals := maps.Clone(e.removals)
	e.removalMu.Unlock()
	entries, err := e.readVolumeRoot()
	if err != nil {
		return nil, err
	}
	users, err := e.volumeUsers(ctx)
	if err != nil {
		return nil, err
	}
	var out []VolumeStatus
	for _, ent := range entries {
		path := filepath.Join(e.volumeRoot, ent.Name())
		size, _ := e.volumeUse(ent.Name()) // one that is newer than the last pass has none yet
		if name, ok := deletedVolume(ent.Name()); ok {
			why, tried := removals[path]
			out = append(out, VolumeStatus{Name: name, Leftover: path, Deleting: tried && why == "", DeleteError: why, Use: size})
			continue
		}
		if !validVolumeName(ent.Name()) {
			continue
		}
		use := e.volumeUses[ent.Name()]
		st := VolumeStatus{Name: ent.Name(), UsedBy: users[ent.Name()], LastContainer: use.Container, LastGiven: use.Given, Created: use.Created, Use: size}
		if !ent.IsDir() {
			st.Problem = path + " is not a plain directory (symlink or file)"
		}
		out = append(out, st)
	}
	slices.SortStableFunc(out, func(a, b VolumeStatus) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// volumePermit is what PermitVolumeDeletion gave out.
type volumePermit struct {
	name string
	made time.Duration // by sinceBoot
}

// sinceBoot is a clock that nobody sets and that goes on while the machine is suspended,
// which the monotonic one of package time does not. (While a virtual machine is paused from
// outside, none of its clocks need go on.)
func sinceBoot() time.Duration {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		panic(err) // every Linux that Go runs on has it
	}
	return time.Duration(ts.Nano())
}

// PermitVolumeDeletion returns what DeleteVolume of name needs, once, within
// volumeDetachWait from now. The caller asks for it right before: whatever then holds up
// the deletion (the network, or this process being stopped), the time counts from before
// it was sent, and no other clock is asked.
func (e *Engine) PermitVolumeDeletion(name string) string {
	e.removalMu.Lock()
	defer e.removalMu.Unlock()
	maps.DeleteFunc(e.volumePermits, func(_ string, p volumePermit) bool { return sinceBoot()-p.made > volumeDetachWait })
	permit := rand.Text()
	e.volumePermits[permit] = volumePermit{name: name, made: sinceBoot()}
	return permit
}

// usePermit takes the permit back and returns when it was made. Whether that is too long
// ago is for detachVolume to say.
func (e *Engine) usePermit(permit, name string) (time.Duration, error) {
	if permit == "" {
		return 0, errors.New("the request has no permit, as from a control plane that is older than this agent; nothing was deleted, update the control plane")
	}
	e.removalMu.Lock()
	defer e.removalMu.Unlock()
	p, ok := e.volumePermits[permit]
	if !ok || p.name != name {
		return 0, errors.New("the permit of the request is not good, or no longer: it came late, or the agent has started again; nothing was deleted, try again")
	}
	delete(e.volumePermits, permit)
	return p.made, nil
}

// DeleteVolume deletes the volume name and all that is in it, if nothing uses it
// (volumeUsers). For the directory name of what is left of a deleted one (the last part
// of VolumeStatus.Leftover) it removes that, and never a volume that has its name since.
//
// Without an error the volume is gone. finished is false if files of it are there still:
// they are being removed, or left says where they are and why they could not be. An error
// means that no volume was deleted, or that a leftover is still there. permit is from
// PermitVolumeDeletion.
func (e *Engine) DeleteVolume(ctx context.Context, name, permit string) (finished bool, left string, err error) {
	vol, leftover := deletedVolume(name)
	if !leftover {
		vol = name
	}
	if !validVolumeName(vol) {
		return false, "", fmt.Errorf("volume %q: name must match %s", name, volumeName)
	}
	permitted, err := e.usePermit(permit, name)
	if err != nil {
		return false, "", fmt.Errorf("volume %s: %w", name, err)
	}
	dir, err := e.detachVolume(ctx, name, leftover, permitted)
	if err != nil {
		return false, "", fmt.Errorf("volume %s: %w", name, err)
	}
	done := make(chan error, 1)
	safe.Go(e.logger, "workload-volume-delete", func() {
		err := fmt.Errorf("the removal ended with a panic; the rest is in %s on the node", dir)
		defer func() { done <- err }()
		err = e.removeDetached(vol, dir)
	})
	t := time.NewTimer(volumeDeleteWait)
	defer t.Stop()
	select {
	case err := <-done:
		switch {
		case err == nil:
			return true, "", nil
		case leftover: // to remove it was all that was asked
			return false, "", fmt.Errorf("volume %s: %w", name, err)
		}
		return false, err.Error(), nil
	case <-t.C:
	case <-ctx.Done():
	}
	return false, "", nil
}

// detachVolume renames the volume name, or finds the leftover, and returns the
// directory to remove, marked as being removed. permitted is when its permit was made.
func (e *Engine) detachVolume(ctx context.Context, name string, leftover bool, permitted time.Duration) (string, error) {
	// The caller's timeout does not get here. Once it has given up, the volume may be
	// declared again, by a push that waits for the lock behind this or is yet to come.
	inTime := func() error {
		if sinceBoot()-permitted > volumeDetachWait {
			return errors.New("the request came late, or the agent or its runtime was busy for too long; nothing was deleted, try again")
		}
		return ctx.Err()
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := inTime(); err != nil {
		return "", err
	}
	entries, err := e.readVolumeRoot()
	if err != nil {
		return "", err
	}
	// Also what makes name one entry of the volume root, not a path.
	if !slices.ContainsFunc(entries, func(ent fs.DirEntry) bool { return ent.Name() == name }) {
		return "", errors.New("there is no such volume on this node")
	}
	dir := filepath.Join(e.volumeRoot, name)
	if leftover {
		if err := unmounted(dir); err != nil {
			return "", err
		}
	} else if dir, err = e.renameVolume(ctx, name, inTime); err != nil {
		return "", err
	}
	e.removalMu.Lock()
	defer e.removalMu.Unlock()
	if why, tried := e.removals[dir]; tried && why == "" {
		return "", errors.New("its files are being removed")
	}
	e.removals[dir] = ""
	return dir, nil
}

// renameVolume is the deletion proper: after it no container can get the volume. inTime
// is asked again right before, as the runtime may have been slow to answer.
func (e *Engine) renameVolume(ctx context.Context, name string, inTime func() error) (string, error) {
	if !e.known || e.restored {
		return "", errors.New("the control plane has not sent this node its containers yet, so what uses the volume is not known")
	}
	users, err := e.volumeUsers(ctx)
	if err != nil {
		return "", err
	}
	if u := users[name]; len(u) > 0 {
		return "", fmt.Errorf("in use by %s", strings.Join(u, ", "))
	}
	dir := filepath.Join(e.volumeRoot, name)
	if fi, err := os.Lstat(dir); err != nil {
		return "", err
	} else if !fi.IsDir() {
		return "", fmt.Errorf("%s is not a plain directory (symlink or file); not deleting it", dir)
	}
	if err := unmounted(dir); err != nil {
		return "", err
	}
	if err := inTime(); err != nil {
		return "", err
	}
	to := filepath.Join(e.volumeRoot, deletedPrefix+name+"."+rand.Text())
	if err := os.Rename(dir, to); err != nil {
		return "", err
	}
	if d, err := os.Open(e.volumeRoot); err == nil {
		_ = d.Sync() // it must not come back after a power failure
		d.Close()
	}
	use := e.volumeUses[name]
	e.logger.Info("workload: volume deleted", "volume", name, "last_container", use.Container, "last_given", use.Given, "removing", to)
	e.saveVolumeUses()
	return to, nil
}

// unmounted fails if something is mounted at or below dir. What an operator mounted
// there is not the volume's: removing the files would empty that filesystem.
func unmounted(dir string) error {
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return err
	}
	mounts, err := os.ReadFile(volumeMountinfo)
	if err != nil {
		return err
	}
	if m := mountWithin(string(mounts), real); m != "" {
		return fmt.Errorf("a filesystem is mounted at %s; unmount it first", m)
	}
	return nil
}

// mountWithin is a mount point at or below dir ("" = none).
func mountWithin(mountinfo, dir string) string {
	for line := range strings.Lines(mountinfo) {
		if fields := strings.Fields(line); len(fields) >= 5 {
			if m := unescapeMount(fields[4]); within(m, dir) {
				return m
			}
		}
	}
	return ""
}

// removeDetached removes dir, what is left of the deleted volume name.
func (e *Engine) removeDetached(name, dir string) error {
	err := errors.New("the removal ended with a panic") // unless removeAll returns
	defer func() {
		e.removalMu.Lock()
		defer e.removalMu.Unlock()
		if err == nil {
			delete(e.removals, dir)
		} else {
			e.removals[dir] = err.Error()
		}
	}()
	if err = removeAll(dir); err == nil { // as much as it can, whatever the error
		return nil
	}
	e.logger.Warn("workload: files of a deleted volume are left", "volume", name, "dir", dir, "error", err)
	return fmt.Errorf("not all of its files could be removed; the rest is in %s on the node: %w", dir, err)
}

// ResumeRemovals goes on with what an earlier agent left of the volumes it deleted, one
// after the other, and returns when it has tried them all. What cannot be removed then has
// its reason again. It is to be called once, when the agent starts. No volume is deleted
// by this: those were, when they got the name that DeleteVolume makes.
func (e *Engine) ResumeRemovals(ctx context.Context) {
	entries, err := e.readVolumeRoot()
	if err != nil {
		e.logger.Warn("workload: not looked for files of deleted volumes", "error", err)
		return
	}
	type rest struct{ name, dir string }
	var todo []rest
	e.removalMu.Lock()
	for _, ent := range entries {
		name, ok := deletedVolume(ent.Name())
		// Only a directory with a name as DeleteVolume makes them, not one that somebody
		// chose: nobody asks for this removal.
		if !ok || !ent.IsDir() || len(ent.Name()) != len(deletedPrefix+name+".")+deletedRandom {
			continue
		}
		dir := filepath.Join(e.volumeRoot, ent.Name())
		if _, tried := e.removals[dir]; tried {
			continue
		}
		e.removals[dir] = "" // all of them now: none is left because an agent stopped
		todo = append(todo, rest{name, dir})
	}
	e.removalMu.Unlock()
	for _, r := range todo {
		if ctx.Err() != nil {
			return
		}
		if err := unmounted(r.dir); err != nil { // now, as the ones before may have taken long
			e.removalMu.Lock()
			e.removals[r.dir] = err.Error()
			e.removalMu.Unlock()
			e.logger.Warn("workload: files of a deleted volume are left", "volume", r.name, "dir", r.dir, "error", err)
			continue
		}
		e.logger.Info("workload: going on with the removal of a deleted volume", "volume", r.name, "removing", r.dir)
		func() {
			defer safe.Recover(e.logger, "workload-volume-removals") // the others are tried all the same
			_ = e.removeDetached(r.name, r.dir)
		}()
	}
}

// deletedRandom is how long the random part of a leftover's name is.
var deletedRandom = len(rand.Text())

// Leftovers is what the last attempt to remove a deleted volume left on the node, nil if
// nothing. What is being removed now does not count. Why it is left is not in it, as that
// can name a file, and a container chose the name: Volumes has it.
func (e *Engine) Leftovers() *pbstat.DeletedVolumesStat {
	e.removalMu.Lock()
	var left []string
	for dir, why := range e.removals {
		if why == "" {
			continue
		}
		if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
			delete(e.removals, dir) // somebody removed it on the node
			continue
		}
		left = append(left, dir)
	}
	e.removalMu.Unlock()
	if len(left) == 0 {
		return nil
	}
	st := &pbstat.DeletedVolumesStat{LeftoverCount: uint64(len(left)), LeftoverExample: slices.Min(left)}
	if sample, _ := e.diskNow(); sample != nil {
		for _, dir := range left {
			st.LeftoverBytes += sample.volumes[filepath.Base(dir)].Bytes
		}
	}
	return st
}

// volumeUse is what the node remembers of a volume. The directory's own times say
// nothing of the kind: the containers change them.
type volumeUse struct {
	Created   time.Time `json:"created,omitzero"`   // when the agent made the directory
	Given     time.Time `json:"given,omitzero"`     // when Container was created with it
	Container string    `json:"container,omitzero"` // the last one
}

// WithVolumeRecord keeps what Volumes says of a volume's past in the file at path, over
// restarts of the agent. An unusable file is logged and treated as none.
func WithVolumeRecord(path string) Option {
	return func(e *Engine) {
		e.volumeRecord = path
		privfile.RemoveTemps(path)
		uses, err := readVolumeUses(path)
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				e.logger.Warn("workload: volume record not used; when a volume was last given to a container is not known until the next time", "error", err)
			}
			return
		}
		e.volumeUses = uses
	}
}

func readVolumeUses(path string) (map[string]volumeUse, error) {
	f, err := privfile.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	uses := map[string]volumeUse{}
	if err := json.NewDecoder(f).Decode(&uses); err != nil {
		return nil, fmt.Errorf("decode %s: %w", path, err)
	}
	if uses == nil { // "null"
		uses = map[string]volumeUse{}
	}
	return uses, nil
}

// noteVolumeCreated notes that the directory of the volume name was just made.
func (e *Engine) noteVolumeCreated(name string) {
	e.volumeUses[name] = volumeUse{Created: e.now().UTC()}
	e.volumeUsesDirty = true
}

// noteVolumesGiven notes that a container of spec was just created.
func (e *Engine) noteVolumesGiven(spec Spec) {
	for _, v := range VolumeNames(spec.Volumes, spec.EnvFiles) {
		use := e.volumeUses[v]
		use.Given, use.Container = e.now().UTC(), spec.Name
		e.volumeUses[v] = use
		e.volumeUsesDirty = true
	}
}

// saveVolumeUses forgets the volumes that somebody removed on the node, and writes the
// volume record if anything in it changed. Called with e.mu held.
func (e *Engine) saveVolumeUses() {
	for name := range e.volumeUses {
		if _, err := os.Lstat(filepath.Join(e.volumeRoot, name)); errors.Is(err, fs.ErrNotExist) {
			delete(e.volumeUses, name)
			e.volumeUsesDirty = true
		}
	}
	if !e.volumeUsesDirty {
		return
	}
	if e.volumeRecord != "" {
		data, err := json.MarshalIndent(e.volumeUses, "", "  ")
		if err == nil {
			err = privfile.WriteDurable(e.volumeRecord, data, 0o600)
		}
		if err != nil {
			// Still dirty: the next converge writes it again.
			e.logger.Error("workload: volume record write", "path", e.volumeRecord, "error", err)
			return
		}
	}
	e.volumeUsesDirty = false
}

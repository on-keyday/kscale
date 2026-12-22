package workload

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
)

// Container logs. A CRI runtime discards a container's stdout / stderr unless
// the caller names a file for them: PodSandboxConfig.log_directory joined with
// ContainerConfig.log_path. The engine names one per container NAME, in a
// directory of its own under the log root:
//
//	<log root>/<name>/0.log                      the file the runtime writes
//	<log root>/<name>/0.log.<UTC time of rotation>   older generations
//
// The path is the agent's to choose, never the declaration's (as with volumes:
// a path from a spec would let it write anywhere on the node as root). The
// directory is 0700 and never mounted into a container; a log can hold whatever
// the program prints, secrets included.
//
// One file per name, not per container: the runtime opens the file for append,
// so a recreated container (a restart after a crash, a spec change) continues
// the file of the one before it, and the output just before a crash stays
// readable while the next run is already writing. Every line carries the
// runtime's timestamp, which tells the runs apart.
//
// The agent creates the live file itself, before every create of a container
// and in every rotation. The runtime opens it with O_CREATE, and a file it had
// to create would be root's with mode 0640, which the agent (its own user, no
// CAP_DAC_OVERRIDE) could not read. A file that exists keeps its owner and
// mode, and root can write to it. A live file the agent cannot read all the
// same (an agent that did not do this left it, or someone deleted the agent's)
// is rotated by the next converge, whatever its size and the size limit. What such a file holds
// stays unreadable to the agent, which can only rename and delete it.
//
// Rotation is the caller's job in CRI: rename the file, then ReopenContainerLog
// so the runtime moves to the new one (the kubelet does the same). It runs in each
// converge, so a file can exceed the limit by what the container writes in one
// converge interval. At most logMaxFiles files are kept per container, the one
// being written included.
//
// A container removed from the desired set loses its logs with it: the name
// may be declared again for something else, and nothing else would ever free
// the space. Every converge also removes the log files of any directory under
// the root that belongs to no desired container (sweepLogs), which covers a
// removal that was interrupted. Only the files named as above are ever
// deleted, and a directory only once it is empty.
//
// A container created before the engine named a log file keeps running without
// one until it is next recreated (the log file is not part of the spec hash, so
// turning logs on recreates nothing). For the same reason a container keeps the
// file it was created with when the agent is restarted with another root: the
// runtime goes on writing there, where this engine neither rotates nor reads,
// until the container is recreated.
const (
	DefaultLogMaxSize  = 10 << 20
	DefaultLogMaxFiles = 5

	logFile = "0.log"
	// logStamp orders the rotated files by name. Fixed width, UTC.
	logStamp = "20060102T150405.000000000Z"
)

// WithLogs makes the engine keep every container's stdout / stderr under root
// (a directory of the agent's own: it removes what it finds in a container's
// directory there). A file is rotated once it reaches maxSize bytes (0 or
// less: not for its size), and maxFiles files are kept per container, the one being
// written included (minimum 2). Without it (or with root "") containers are created without a
// log file, as before.
func WithLogs(root string, maxSize int64, maxFiles int) Option {
	return func(e *Engine) {
		e.logRoot = root
		e.logMaxSize = maxSize
		e.logMaxFiles = max(maxFiles, 2)
	}
}

// logDirName is the directory of a container's logs under the log root. A
// container name is free-form (it may hold "/" or be ".."), so only a name that
// is a flat token is used as it is; any other becomes "_" plus a digest, which
// no flat token equals (those start with a letter or digit).
func logDirName(name string) string {
	if volumeName.MatchString(name) && !strings.Contains(name, "..") {
		return name
	}
	sum := sha256.Sum256([]byte(name))
	return "_" + hex.EncodeToString(sum[:16])
}

func (e *Engine) logDir(name string) string {
	return filepath.Join(e.logRoot, logDirName(name))
}

// ensureLogDir makes the container's log directory (0700) and in it the log
// file exist. No-op when logs are off. The root and the directory must be plain
// directories of the agent's own user that no one else can write to: the
// runtime (root) opens the file by this path, so a directory someone else
// prepared could redirect its writes or expose the log. A failure stops the
// create: the runtime would fail to open the file at start as well.
func (e *Engine) ensureLogDir(name string) error {
	if e.logRoot == "" {
		return nil
	}
	if err := os.MkdirAll(e.logRoot, 0o700); err != nil {
		return fmt.Errorf("log root: %w", err)
	}
	if err := ownDir(e.logRoot); err != nil {
		return fmt.Errorf("log root: %w", err)
	}
	dir := e.logDir(name)
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("log directory: %w", err)
	}
	if err := ownDir(dir); err != nil {
		return fmt.Errorf("log directory: %w", err)
	}
	if err := e.ensureLogFile(dir); err != nil {
		return fmt.Errorf("log file: %w", err)
	}
	return nil
}

// ensureLogFile makes dir's live log file exist, created by the agent. One the
// agent cannot read is left for now: the container of before may still write to
// it (replaceUnreadableLog, or the rotation at the end of the converge).
func (e *Engine) ensureLogFile(dir string) error {
	live := filepath.Join(dir, logFile)
	f, err := openLog(live)
	switch {
	case err == nil:
		return f.Close()
	case errors.Is(err, fs.ErrNotExist):
		return createLog(live)
	case errors.Is(err, fs.ErrPermission):
		return nil
	}
	return err
}

// replaceUnreadableLog rotates name's live log file if the agent cannot read
// it, so that the container about to be created writes to one it can. Called
// once the container of before is torn down: nothing holds the file open. A
// failure does not stop the create; the converge's rotation tries again.
func (e *Engine) replaceUnreadableLog(ctx context.Context, name string) {
	if e.logRoot == "" {
		return
	}
	dir := e.logDir(name)
	if !logUnreadable(filepath.Join(dir, logFile)) {
		return
	}
	if err := e.rotateLog(ctx, dir, nil); err != nil {
		e.logger.Warn("workload: replace a container log the agent cannot read", "name", name, "error", err)
	}
}

// logUnreadable reports whether path is there but the agent may not read it.
func logUnreadable(path string) bool {
	f, err := openLog(path)
	if err != nil {
		return errors.Is(err, fs.ErrPermission)
	}
	f.Close()
	return false
}

// createLog creates an empty log file of the agent's own. Only the agent reads
// it; the runtime (root) writes to it whatever its mode.
func createLog(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	return f.Close()
}

// openLog opens a log file for reading. A symlink or anything but a regular
// file is refused.
func openLog(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err == nil && !fi.Mode().IsRegular() {
		err = fmt.Errorf("%s is not a regular file", path)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// ownDir checks that dir is a plain directory (not a symlink) owned by this
// process's user and writable by no one else.
func ownDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a plain directory", dir)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%s is owned by uid %d, not by the agent's (%d)", dir, st.Uid, os.Geteuid())
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s is writable by others (mode %04o)", dir, fi.Mode().Perm())
	}
	return nil
}

// removeLogDir deletes the log files in dir and then dir itself. Only files
// with a log file's name: a directory that holds anything else is left (with
// that content), so a log root pointed at a directory shared with something
// else loses nothing but logs.
func removeLogDir(dir string) error {
	fi, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a plain directory", dir)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, ent := range entries {
		if n := ent.Name(); n == logFile || strings.HasPrefix(n, logFile+".") {
			if err := os.Remove(filepath.Join(dir, n)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
	}
	return os.Remove(dir)
}

// sweepLogs removes the logs of every directory under the log root that keep
// names does not account for: the containers no longer desired, in this
// converge or an earlier one that could not finish the removal. keep holds the
// container names whose logs stay (the desired ones, and those whose teardown
// failed: they may still write). Called with e.mu held.
func (e *Engine) sweepLogs(keep map[string]bool) {
	if e.logRoot == "" {
		return
	}
	entries, err := os.ReadDir(e.logRoot)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			e.logger.Warn("workload: sweep container logs", "error", err)
		}
		return
	}
	dirs := make(map[string]bool, len(keep))
	for name := range keep {
		dirs[logDirName(name)] = true
	}
	e.logMu.Lock()
	defer e.logMu.Unlock()
	for _, ent := range entries {
		if dirs[ent.Name()] || !ent.IsDir() {
			continue
		}
		if err := removeLogDir(filepath.Join(e.logRoot, ent.Name())); err != nil {
			// Once per directory: it is tried again on every converge.
			if !e.sweepWarned[ent.Name()] {
				e.logger.Warn("workload: remove container logs", "dir", ent.Name(), "error", err)
				e.sweepWarned[ent.Name()] = true
			}
			continue
		}
		delete(e.sweepWarned, ent.Name())
		e.logger.Info("workload: container logs removed", "dir", ent.Name())
	}
}

// rotatedLogs are the rotated files in dir, oldest first.
func rotatedLogs(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, ent := range entries {
		if strings.HasPrefix(ent.Name(), logFile+".") && ent.Type().IsRegular() {
			out = append(out, ent.Name())
		}
	}
	sort.Strings(out)
	return out, nil
}

// rotateLogs rotates each desired container's log file that reached the size
// limit, or that the agent cannot read, and deletes the generations beyond the file limit. Called with e.mu
// held, at the end of a converge. Its error is for the agent's log, not the
// converge's result: the desired set is applied whether or not a file could be
// rotated, and the next converge tries again.
func (e *Engine) rotateLogs(ctx context.Context) error {
	if e.logRoot == "" {
		return nil
	}
	var errs []error
	// The containers are listed only if a file needs rotating, and after the
	// converge: it may have replaced the one that was writing.
	var ctrs map[string]*criapi.Container
	for name := range e.desired {
		dir := e.logDir(name)
		if e.needsRotation(filepath.Join(dir, logFile)) {
			if ctrs == nil {
				var err error
				if _, ctrs, err = e.managed(ctx); err != nil {
					return err
				}
			}
			if err := e.rotateLog(ctx, dir, ctrs[name]); err != nil {
				errs = append(errs, fmt.Errorf("rotate log of %q: %w", name, err))
			}
		}
		old, err := rotatedLogs(dir)
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				errs = append(errs, fmt.Errorf("logs of %q: %w", name, err))
			}
			continue
		}
		for i := 0; i < len(old)-(e.logMaxFiles-1); i++ {
			if err := os.Remove(filepath.Join(dir, old[i])); err != nil && !errors.Is(err, fs.ErrNotExist) {
				errs = append(errs, fmt.Errorf("logs of %q: %w", name, err))
			}
		}
	}
	return errors.Join(errs...)
}

func (e *Engine) needsRotation(live string) bool {
	fi, err := os.Lstat(live)
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	if e.logMaxSize > 0 && fi.Size() >= e.logMaxSize {
		return true
	}
	return logUnreadable(live)
}

// rotateLog moves dir's log file aside, creates the new one and has the
// runtime move to it. Only a running container holds the file open; any other
// opens the new one at its next start. If the new file cannot be created or
// the runtime cannot reopen, the old one is moved back (over the new one): the
// container still writes to it, and under its rotated name it would grow
// without anything looking at its size.
func (e *Engine) rotateLog(ctx context.Context, dir string, ctr *criapi.Container) error {
	// A reader (TailLog) never sees the moment between the rename and the new
	// file.
	e.logMu.Lock()
	defer e.logMu.Unlock()
	live := filepath.Join(dir, logFile)
	rotated := live + "." + e.now().UTC().Format(logStamp)
	if err := os.Rename(live, rotated); err != nil {
		return err
	}
	err := createLog(live)
	if err != nil {
		err = fmt.Errorf("create: %w", err)
	} else if ctr != nil && ctr.State == criapi.ContainerState_CONTAINER_RUNNING {
		if _, err = e.rt.ReopenContainerLog(ctx, &criapi.ReopenContainerLogRequest{ContainerId: ctr.Id}); err != nil {
			err = fmt.Errorf("reopen: %w", err)
		}
	}
	if err != nil {
		if back := os.Rename(rotated, live); back != nil {
			return fmt.Errorf("%w (and the file could not be moved back: %v)", err, back)
		}
	}
	return err
}

// ErrNoLog is TailLog's error for a container that has no log file on this
// node: logs are off, the container was never created here, or it was created
// before the agent kept logs and has not been recreated since.
var ErrNoLog = errors.New("no log file")

// MaxLogTail is the most TailLog returns in one call.
const MaxLogTail = 1 << 20

// TailLog returns the end of the named container's log: at most maxBytes
// (capped at MaxLogTail) of whole lines in the runtime's format ("<RFC 3339
// time> <stdout|stderr> <P|F> <text>"), oldest first, continuing into the
// rotated files when the current one is shorter. more reports that older output
// exists beyond what was returned. A rotated file the agent cannot read (see
// the top of this file) ends the read like that; if nothing newer was logged,
// its error is returned instead of an empty log. It reads the files only, so it
// neither waits for a converge nor needs the runtime (it waits for a rotation
// or a removal in progress, so that it reads the files as one of them left
// them).
func (e *Engine) TailLog(name string, maxBytes int) (data []byte, more bool, err error) {
	if e.logRoot == "" {
		return nil, false, fmt.Errorf("%w: this agent keeps no container logs", ErrNoLog)
	}
	maxBytes = min(maxBytes, MaxLogTail)
	if maxBytes <= 0 {
		return nil, false, errors.New("max bytes must be positive")
	}
	dir := e.logDir(name)
	e.logMu.Lock()
	defer e.logMu.Unlock()
	files, err := rotatedLogs(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, ErrNoLog
	}
	if err != nil {
		return nil, false, err
	}
	files = append(files, logFile)
	found := false
	var parts [][]byte // newest first
	left := maxBytes
	for i := len(files) - 1; i >= 0; i-- {
		if left == 0 {
			more = true // an older file was not read at all
			break
		}
		part, cut, err := tailFile(filepath.Join(dir, files[i]), left)
		if errors.Is(err, fs.ErrNotExist) {
			continue // rotated or pruned since the listing (or no live file yet)
		}
		if errors.Is(err, fs.ErrPermission) && left < maxBytes {
			more = true
			break
		}
		if err != nil {
			return nil, false, err
		}
		found = true
		if cut {
			more = true
		}
		parts = append(parts, part)
		left -= len(part)
		if cut {
			break
		}
	}
	if !found {
		return nil, false, ErrNoLog
	}
	for i := len(parts) - 1; i >= 0; i-- {
		data = append(data, parts[i]...)
	}
	return data, more, nil
}

// tailFile reads the whole lines within the last n bytes of path (all of it
// if shorter); cut reports that the file holds more before them. A symlink or
// anything but a regular file is refused.
func tailFile(path string, n int) (data []byte, cut bool, err error) {
	f, err := openLog(path)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	off := max(fi.Size()-int64(n), 0)
	if off == 0 {
		data, err = io.ReadAll(io.NewSectionReader(f, 0, fi.Size()))
		return data, false, err
	}
	// One byte more than asked: if it is a newline the read begins at a line's
	// start, else what precedes the first newline is the rest of a line whose
	// start was not read, and is dropped.
	data, err = io.ReadAll(io.NewSectionReader(f, off-1, fi.Size()-off+1))
	if err != nil {
		return nil, false, err
	}
	nl := bytes.IndexByte(data, '\n')
	if nl < 0 {
		return nil, true, nil
	}
	return data[nl+1:], true, nil
}

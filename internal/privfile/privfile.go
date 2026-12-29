// Package privfile keeps state an agent writes for its own later runs: a file
// private to the agent's user, replaced atomically and synced, so it survives a
// reboot, and refused on read when anyone else could have written it.
package privfile

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

// tempPattern is the os.CreateTemp pattern of path's temp files, also a glob.
func tempPattern(path string) string {
	return "." + filepath.Base(path) + ".tmp-*"
}

// WriteDurable replaces path with data through a temp file in the same
// directory, renamed into place, with the file and the directory synced: a
// reader sees the old or the new content, and the new one is still there after
// a reboot (an unsynced rename may not be).
func WriteDurable(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, tempPattern(path))
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op once renamed
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

func sparePath(path string) string {
	return filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".spare")
}

// KeepSpare sees to it that a file of size bytes is beside path, for WriteSpare: disk that
// path has to itself while there is some left.
func KeepSpare(path string, size int) error {
	spare := sparePath(path)
	if fi, err := os.Lstat(spare); err == nil && fi.Mode().IsRegular() && fi.Size() >= int64(size) {
		return nil
	}
	RemoveTemps(spare)
	fill := make([]byte, size)
	_, _ = rand.Read(fill) // a filesystem that compresses would keep nothing for zeros
	return WriteDurable(spare, fill, 0o600)
}

// WriteSpare is WriteDurable for a full disk: it writes data over the file that KeepSpare
// left and swaps that with path, which takes no new blocks unless the filesystem copies on
// write (btrfs). What path was is the spare file from then on, so with data of always the
// same size this works any number of times. Without a file at path, or a filesystem that can
// swap two, the spare file is used up.
func WriteSpare(path string, data []byte, perm os.FileMode) error {
	spare := sparePath(path)
	f, err := os.OpenFile(spare, os.O_WRONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if fi.Size() < int64(len(data)) {
		return fmt.Errorf("%s: %d bytes, too small for %d", spare, fi.Size(), len(data))
	}
	if err := f.Chmod(perm); err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Truncate(int64(len(data))); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if unix.Renameat2(unix.AT_FDCWD, spare, unix.AT_FDCWD, path, unix.RENAME_EXCHANGE) != nil {
		if err := os.Rename(spare, path); err != nil {
			return err
		}
	}
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

// Open opens path for reading if it is a regular file that belongs to this
// process's user and that no one else can read or write. A missing file is an
// error wrapping os.ErrNotExist.
func Open(path string) (*os.File, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 {
		f.Close()
		return nil, fmt.Errorf("%s: mode %v, want a regular file private to its owner", path, fi.Mode())
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		f.Close()
		return nil, fmt.Errorf("%s: owned by uid %d, not this agent (%d)", path, st.Uid, os.Geteuid())
	}
	return f, nil
}

// RemoveTemps removes the temp files a WriteDurable of path left when the
// process died in the middle of it: they hold what the file holds.
func RemoveTemps(path string) {
	tmps, err := filepath.Glob(filepath.Join(filepath.Dir(path), tempPattern(path)))
	if err != nil {
		return
	}
	for _, t := range tmps {
		_ = os.Remove(t)
	}
}

// Remove removes path and its temp files, and reports whether path was there.
// The directory is synced, so the file does not come back after a reboot.
func Remove(path string) (bool, error) {
	RemoveTemps(path)
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return true, nil
}

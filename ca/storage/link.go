package storage

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// NotThere says what a failure to read the file at path (readErr) means for a caller that
// makes something new when there is no file: nil when the path is truly not there, an error
// otherwise.
//
// A link to a place that is not there reads as "no such file" exactly as an absent path does,
// but what it leads to may only be on a volume that is not mounted yet. Taken for absent, it
// would be replaced by something new: another root CA, an empty desired state, another key, a
// second enrollment.
func NotThere(path string, readErr error) error {
	if !errors.Is(readErr, fs.ErrNotExist) {
		return readErr
	}
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	target, err := os.Readlink(path)
	if err != nil {
		return fmt.Errorf("%s is there, but reading it says there is no such file: %w", path, readErr)
	}
	return fmt.Errorf("%s is a link to %s, which is not there: it may sit behind a mount that has "+
		"not happened yet. Nothing is made in its place: %w", path, target, readErr)
}

// ResolveLink returns the path to rename a new version of the file at path to: path itself,
// or, when that is a link, the file it leads to. A rename onto the link would replace the link
// and leave the file it leads to, on another volume perhaps, at its old content for good. A
// link to a place that is not there is an error (NotThere).
func ResolveLink(path string) (string, error) {
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return path, nil
	}
	if err != nil {
		return "", err
	}
	if fi.Mode()&fs.ModeSymlink == 0 {
		return path, nil
	}
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		if nerr := NotThere(path, err); nerr != nil {
			return "", nerr
		}
		return "", err // the link went away meanwhile
	}
	return target, nil
}

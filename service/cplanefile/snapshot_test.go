package cplanefile

import (
	"errors"
	"io/fs"
	"os"
	"slices"
	"syscall"
	"testing"
)

// Only a version that is lost is left out. One that cannot be read now, for a reason that
// says nothing about its content, makes the snapshot fail.
func TestSnapshotTellsLostFromUnreadable(t *testing.T) {
	for _, c := range []struct {
		err  error
		lost bool
	}{
		{syscall.ENOENT, true},
		{syscall.EIO, true},
		{syscall.EUCLEAN, true},
		{syscall.EBADMSG, true},
		{syscall.EMFILE, false},
		{syscall.ENFILE, false},
		{syscall.EACCES, false},
	} {
		s, err := NewStore(t.TempDir(), Options{})
		if err != nil {
			t.Fatal(err)
		}
		mustPut(t, s, "a", "v1")
		mustPut(t, s, "a", "v2")
		v1 := Digest([]byte("v1"))
		s.open = func(name string) (*os.File, error) {
			if name == s.blobPath(v1) {
				return nil, &fs.PathError{Op: "open", Path: name, Err: c.err}
			}
			return os.Open(name)
		}
		snap, err := s.Snapshot(nil)
		if !c.lost {
			if !errors.Is(err, c.err) || snap != nil {
				t.Errorf("%v: snapshot %v, error %v", c.err, snap, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%v: %v", c.err, err)
			continue
		}
		if !slices.Equal(snap.Missing, []string{v1}) || len(snap.Blobs) != 1 {
			t.Errorf("%v: missing %v, %d blobs", c.err, snap.Missing, len(snap.Blobs))
		}
		snap.Close()
	}
}

func TestVerifyTellsLostFromUnreadable(t *testing.T) {
	s, err := NewStore(t.TempDir(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	mustPut(t, s, "a", "v1")
	snap, err := s.Snapshot(nil)
	if err != nil {
		t.Fatal(err)
	}
	b := &snap.Blobs[0]
	if err := b.Verify(); err != nil {
		t.Error(err)
	}
	if err := os.WriteFile(s.blobPath(b.Digest), []byte("vX"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := b.Verify(); !errors.Is(err, ErrBlobLost) {
		t.Errorf("changed content: %v", err)
	}
	snap.Close()
	if err := b.Verify(); err == nil || errors.Is(err, ErrBlobLost) {
		t.Errorf("a failed read: %v", err)
	}
}

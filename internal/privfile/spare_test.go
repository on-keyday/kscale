package privfile

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
)

func TestWriteSpare(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	if err := WriteSpare(path, []byte("a"), 0o600); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("without a spare file: %v", err)
	}
	if err := WriteDurable(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := KeepSpare(path, 3); err != nil {
		t.Fatal(err)
	}
	if err := WriteSpare(path, []byte("1234"), 0o600); err == nil {
		t.Fatal("wrote more than there is room for")
	}
	if got, _ := os.ReadFile(path); string(got) != "old" {
		t.Fatalf("after a write that failed: %q", got)
	}
	if err := WriteSpare(path, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if got, _ := os.ReadFile(path); string(got) != "new" {
		t.Fatalf("got %q", got)
	}
	if err := WriteSpare(path, []byte("3rd"), 0o600); err != nil {
		t.Fatalf("a second time: %v", err)
	}
	if got, _ := os.ReadFile(path); string(got) != "3rd" {
		t.Fatalf("got %q", got)
	}
}

// On a real filesystem without a free block (needs root).
func TestWriteSpareOnAFullDisk(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mounts a filesystem: needs root")
	}
	for _, fs := range []string{"ext4", "xfs"} {
		t.Run(fs, func(t *testing.T) {
			mkfs, err := exec.LookPath("mkfs." + fs)
			if err != nil {
				t.Skip(err)
			}
			tmp := t.TempDir()
			img, dir := filepath.Join(tmp, "img"), filepath.Join(tmp, "mnt")
			if err := os.WriteFile(img, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Truncate(img, 320<<20); err != nil {
				t.Fatal(err)
			}
			args := []string{img}
			if fs == "ext4" {
				args = []string{"-q", "-m", "0", img}
			}
			if out, err := exec.Command(mkfs, args...).CombinedOutput(); err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if out, err := exec.Command("mount", "-o", "loop", img, dir).CombinedOutput(); err != nil {
				t.Skipf("%v: %s", err, out)
			}
			defer func() { _ = exec.Command("umount", dir).Run() }()
			path := filepath.Join(dir, "state")
			if err := WriteDurable(path, make([]byte, 16<<10), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := KeepSpare(path, 16<<10); err != nil {
				t.Fatal(err)
			}
			f, err := os.Create(filepath.Join(dir, "fill"))
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			for _, n := range []int{1 << 20, 4096, 1} {
				for err = nil; err == nil; {
					if _, err = f.Write(make([]byte, n)); err == nil && n > 1 {
						err = f.Sync()
					}
				}
				if !errors.Is(err, syscall.ENOSPC) {
					t.Fatal(err)
				}
			}
			for _, c := range "abc" {
				data := bytes.Repeat([]byte{byte(c)}, 16<<10)
				if err := WriteDurable(path, data, 0o600); !errors.Is(err, syscall.ENOSPC) {
					t.Fatalf("the disk is not full: %v", err)
				}
				if err := WriteSpare(path, data, 0o600); err != nil {
					t.Fatal(err)
				}
				if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, data) {
					t.Fatalf("%d bytes, %v", len(got), err)
				}
			}
		})
	}
}

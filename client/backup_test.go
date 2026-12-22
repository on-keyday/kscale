package client

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	pb "github.com/on-keyday/kscale/protobuf/proto"
)

func TestSaveBackup(t *testing.T) {
	head := string(ageMagic)
	cut := errors.New("cut")
	for name, c := range map[string]struct {
		chunks []string
		sealed bool // the last chunk, with the digest, came
		end    error
		ok     bool
	}{
		"whole":         {[]string{head + "ab", "cd"}, true, io.EOF, true},
		"no last chunk": {[]string{head + "ab", "cd"}, false, io.EOF, false},
		"stream error":  {[]string{head + "ab"}, true, cut, false},
		"empty":         {nil, true, io.EOF, false},
		"not encrypted": {[]string{"manifest.json"}, true, io.EOF, false},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "b.age")
			i := 0
			var want string
			for _, s := range c.chunks {
				want += s
			}
			sum := sha256.Sum256([]byte(want))
			b, err := saveBackup(path, func() (*pb.BackupChunk, error) {
				i++
				switch {
				case i <= len(c.chunks):
					return &pb.BackupChunk{Data: []byte(c.chunks[i-1])}, nil
				case i == len(c.chunks)+1 && c.sealed:
					return &pb.BackupChunk{Sha256: hex.EncodeToString(sum[:]), LostVersions: 2}, nil
				}
				return nil, c.end
			})
			left, _ := os.ReadDir(dir)
			if !c.ok {
				if err == nil || len(left) != 0 {
					t.Fatalf("err = %v, left %v", err, left)
				}
				return
			}
			got, _ := os.ReadFile(path)
			if err != nil || string(got) != want || b != (SavedBackup{int64(len(want)), hex.EncodeToString(sum[:]), 2}) || len(left) != 1 {
				t.Fatalf("%+v err %v content %q files %v", b, err, got, left)
			}
		})
	}
}

func TestSaveBackupKeepsExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "b.age")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := SaveBackup(t.Context(), nil, path); err == nil {
		t.Fatal("no error")
	}
	if b, _ := os.ReadFile(path); string(b) != "old" {
		t.Fatalf("content %q", b)
	}
}

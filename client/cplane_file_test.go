package client

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

func TestSaveCplaneFile(t *testing.T) {
	digest := func(s string) string { return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(s))) }
	for name, c := range map[string]struct {
		ask, content, says string
		fail               error
		ok                 bool
	}{
		"current":                    {"", "obj", digest("obj"), nil, true},
		"empty file":                 {"", "", digest(""), nil, true},
		"by digest":                  {digest("obj"), "obj", digest("obj"), nil, true},
		"refused":                    {"", "", "", errors.New("permission denied"), false},
		"content is not as said":     {"", "obX", digest("obj"), nil, false},
		"another version than asked": {digest("obj"), "new", digest("new"), nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "netdp.o")
			got, err := saveCplaneFile(t.Context(), func(_ context.Context, req *pbaccess.ResourceCplaneFileActionDownloadArgsDTO) (*pbaccess.ResourceCplaneFileActionDownloadResponseDTO, error) {
				if req.FileName != "n.o" || req.Sha256 != c.ask {
					t.Errorf("asked for %+v", req)
				}
				if c.fail != nil {
					return nil, c.fail
				}
				return &pbaccess.ResourceCplaneFileActionDownloadResponseDTO{FileName: "n.o", Sha256: c.says, Size: uint64(len(c.content)), Content: []byte(c.content)}, nil
			}, "n.o", c.ask, path)
			left, _ := os.ReadDir(dir)
			if !c.ok {
				if err == nil || len(left) != 0 {
					t.Fatalf("err = %v, left %v", err, left)
				}
				return
			}
			b, _ := os.ReadFile(path)
			if err != nil || string(b) != c.content || got != (SavedCplaneFile{len(c.content), c.says}) || len(left) != 1 {
				t.Fatalf("%+v err %v content %q files %v", got, err, b, left)
			}
		})
	}
}

func TestSaveCplaneFileKeepsExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "netdp.o")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := SaveCplaneFile(t.Context(), nil, "n.o", "", path); err == nil {
		t.Fatal("no error")
	}
	if b, _ := os.ReadFile(path); string(b) != "old" {
		t.Fatalf("content %q", b)
	}
}

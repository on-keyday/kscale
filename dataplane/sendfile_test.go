package dataplane

import (
	"crypto/sha256"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	pb "github.com/on-keyday/kscale/protobuf/proto"
)

// A private file is readable by the agent's user only, also when it replaces one
// that was not.
func TestSendFilePrivate(t *testing.T) {
	s := &dpService{hooks: nopHooks{}, fileDir: t.TempDir(), notices: newFileNotices(), logger: slog.New(slog.DiscardHandler)}
	for _, private := range []bool{false, true} {
		if _, err := s.SendFile(t.Context(), &pb.DataplaneServiceSendFileRequest{SaveAs: "a.pem", Content: []byte("x"), Private: private}); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(filepath.Join(s.fileDir, "a.pem"))
		if err != nil {
			t.Fatal(err)
		}
		if got := fi.Mode().Perm()&0o077 == 0; got != private {
			t.Errorf("private %v: mode %v", private, fi.Mode().Perm())
		}
	}
}

type receivedHooks struct {
	nopHooks
	names []string
}

func (h *receivedHooks) OnFileReceived(name string) { h.names = append(h.names, name) }

func digestOf(content string) string {
	return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(content)))
}

func TestSendFileDigest(t *testing.T) {
	hooks := &receivedHooks{}
	s := &dpService{hooks: hooks, fileDir: t.TempDir(), notices: newFileNotices(), logger: slog.New(slog.DiscardHandler)}
	send := func(content, digest string) error {
		_, err := s.SendFile(t.Context(), &pb.DataplaneServiceSendFileRequest{SaveAs: "a", Content: []byte(content), Digest: digest})
		return err
	}
	if err := send("v1", digestOf("v1")); err != nil {
		t.Fatal(err)
	}
	for _, digest := range []string{digestOf("v3"), "sha256:", "md5:00", strings.ToUpper(digestOf("v2")), digestOf("v2")[:70]} {
		if err := send("v2", digest); err == nil {
			t.Errorf("content v2 with digest %q was accepted", digest)
		}
	}
	// The error does not carry the digest of a key.
	if _, err := s.SendFile(t.Context(), &pb.DataplaneServiceSendFileRequest{SaveAs: "a", Content: []byte("v2"), Digest: digestOf("v3"), Private: true}); err == nil || strings.Contains(err.Error(), "sha256") {
		t.Errorf("a private file with another digest: %v", err)
	}
	entries, err := os.ReadDir(s.fileDir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("file store = %v, %v; want only a", entries, err)
	}
	if b, _ := os.ReadFile(filepath.Join(s.fileDir, "a")); string(b) != "v1" || len(hooks.names) != 1 {
		t.Fatalf("a = %q, OnFileReceived %v; want v1 and one call", b, hooks.names)
	}
	// A control plane that predates the digest.
	if err := send("v2", ""); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(s.fileDir, "a")); string(b) != "v2" {
		t.Fatalf("a = %q, want v2", b)
	}
}

func TestHasFile(t *testing.T) {
	s := &dpService{hooks: nopHooks{}, fileDir: t.TempDir(), notices: newFileNotices(), logger: slog.New(slog.DiscardHandler)}
	path := filepath.Join(s.fileDir, "a")
	has := func(content string, private bool) bool {
		t.Helper()
		resp, err := s.HasFile(t.Context(), &pb.DataplaneServiceHasFileRequest{SaveAs: "dir/a", Digest: digestOf(content), Size: int64(len(content)), Private: private})
		if err != nil {
			t.Fatal(err)
		}
		return resp.Present
	}
	if has("v1", false) {
		t.Fatal("a missing file is present")
	}
	if _, err := s.SendFile(t.Context(), &pb.DataplaneServiceSendFileRequest{SaveAs: "dir/a", Content: []byte("v1")}); err != nil {
		t.Fatal(err)
	}
	if !has("v1", false) {
		t.Fatal("the file just sent is not present")
	}
	if has("v2", false) || has("v1+", false) {
		t.Fatal("other content is present")
	}
	if has("v1", true) {
		t.Fatal("a file everybody can read counts as the private one")
	}
	if err := os.Rename(path, path+"2"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path+"2", path); err != nil {
		t.Fatal(err)
	}
	if has("v1", false) {
		t.Fatal("a symlink is present")
	}
	if _, err := s.HasFile(t.Context(), &pb.DataplaneServiceHasFileRequest{SaveAs: "a", Digest: "v1"}); err == nil {
		t.Fatal("a malformed digest: want an error")
	}
}

func TestRemoveStaleTemps(t *testing.T) {
	dir, now := t.TempDir(), time.Now()
	for name, age := range map[string]time.Duration{
		".lb.o.tmp-123": 2 * time.Hour, // left by a crash
		".lb.o.tmp-456": 0,             // another agent writes it now
		"lb.o":          2 * time.Hour,
		"x.tmp-1":       2 * time.Hour,
		".x.tmp-a":      2 * time.Hour,
	} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, now.Add(-age), now.Add(-age)); err != nil {
			t.Fatal(err)
		}
	}
	removeStaleTemps(dir, now.Add(-staleTempAge), slog.New(slog.DiscardHandler))
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if got, want := strings.Join(names, " "), ".lb.o.tmp-456 .x.tmp-a lb.o x.tmp-1"; got != want {
		t.Fatalf("left %q, want %q", got, want)
	}
}

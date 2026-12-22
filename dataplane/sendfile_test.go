package dataplane

import (
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	pb "github.com/on-keyday/kscale/protobuf/proto"
)

// A private file is readable by the agent's user only, also when it replaces one
// that was not.
func TestSendFilePrivate(t *testing.T) {
	s := &dpService{hooks: nopHooks{}, fileDir: t.TempDir(), logger: slog.New(slog.DiscardHandler)}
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

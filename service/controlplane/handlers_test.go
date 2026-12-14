package controlplane

import (
	"context"
	"testing"

	"github.com/on-keyday/kscale/internal/buildinfo"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

func TestVersionReturnsTheBuild(t *testing.T) {
	h := &Handlers{Build: func() buildinfo.Info {
		return buildinfo.Info{Revision: "abc", Time: "2026-12-01T00:00:00Z", Modified: true, GoVersion: "go1.25.0"}
	}}
	got, err := h.Version(context.Background(), &pbaccess.ResourceControlPlaneActionVersionArgsDTO{})
	if err != nil {
		t.Fatal(err)
	}
	if got.Revision != "abc" || got.RevisionTime != "2026-12-01T00:00:00Z" || !got.Modified || got.GoVersion != "go1.25.0" {
		t.Fatalf("got %+v", got)
	}
}

// The real reader in a test binary (no VCS stamp) answers with an empty revision:
// unknown, not an error or a panic.
func TestVersionWithoutVCSStampIsUnknown(t *testing.T) {
	got, err := (&Handlers{}).Version(context.Background(), &pbaccess.ResourceControlPlaneActionVersionArgsDTO{})
	if err != nil {
		t.Fatal(err)
	}
	if got.Revision != "" || got.Modified {
		t.Fatalf("got %+v, want an empty revision", got)
	}
	if got.GoVersion == "" {
		t.Fatalf("go_version empty: %+v", got)
	}
}

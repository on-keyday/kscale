package buildinfo

import (
	"runtime/debug"
	"testing"
)

func TestFromBuildInfoReadsVCSSettings(t *testing.T) {
	got := fromBuildInfo(&debug.BuildInfo{
		GoVersion: "go1.25.0",
		Settings: []debug.BuildSetting{
			{Key: "-compiler", Value: "gc"},
			{Key: "vcs", Value: "git"},
			{Key: "vcs.revision", Value: "0123456789abcdef0123456789abcdef01234567"},
			{Key: "vcs.time", Value: "2026-12-01T00:00:00Z"},
			{Key: "vcs.modified", Value: "true"},
		},
	}, true)
	want := Info{
		Revision:  "0123456789abcdef0123456789abcdef01234567",
		Time:      "2026-12-01T00:00:00Z",
		Modified:  true,
		GoVersion: "go1.25.0",
	}
	if got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

// A binary without the VCS stamp, or no build info at all, is unknown (zero
// revision), never a panic.
func TestFromBuildInfoWithoutStampIsUnknown(t *testing.T) {
	if got := fromBuildInfo(nil, false); got != (Info{}) {
		t.Fatalf("no build info: got %+v", got)
	}
	got := fromBuildInfo(&debug.BuildInfo{GoVersion: "go1.25.0"}, true)
	if got.Revision != "" || got.Modified || got.GoVersion != "go1.25.0" {
		t.Fatalf("unstamped: got %+v", got)
	}
}

// The test binary itself carries no VCS stamp (go test never sets it): Read must
// treat that as unknown.
func TestReadInTestBinaryIsUnknown(t *testing.T) {
	got := Read()
	if got.Revision != "" || got.Time != "" || got.Modified {
		t.Fatalf("test binary reported a VCS stamp: %+v", got)
	}
}

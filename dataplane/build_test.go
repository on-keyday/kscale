package dataplane

import (
	"testing"

	"github.com/on-keyday/kscale/internal/buildinfo"
)

// TestIdentityStatsCarriesBuild: the base Stats entry of every batch says which
// build the agent runs, so the control plane can show it per node.
func TestIdentityStatsCarriesBuild(t *testing.T) {
	s := &dpService{hooks: nopHooks{}, cn: "s1.popcache.dp.system.kscale.local"}
	b := buildStat(buildinfo.Info{Revision: "abc", Time: "2026-12-01T00:00:00Z", Modified: true, GoVersion: "go1.25.0"})
	got := s.identityStats(b)
	if got.CommonName != s.cn || got.Build == nil {
		t.Fatalf("got %+v", got)
	}
	if got.Build.Revision != "abc" || got.Build.VcsTime != "2026-12-01T00:00:00Z" || !got.Build.Modified || got.Build.GoVersion != "go1.25.0" {
		t.Fatalf("build = %+v", got.Build)
	}
}

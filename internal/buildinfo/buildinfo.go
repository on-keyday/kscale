// Package buildinfo reads the build of the running binary from the VCS stamp the
// Go toolchain embeds (runtime/debug.BuildInfo: vcs.revision, vcs.time,
// vcs.modified). Agents report it to the control plane on the stat stream, and the
// control plane serves its own through `cplane version`, so a deploy can tell
// which commit each process really runs.
//
// The stamp is absent when the binary was built outside the repository, with
// -buildvcs=false, from a list of .go files, or is a test binary; Revision is then
// empty, which every reader treats as "unknown". vcs.modified is true when the
// working tree had uncommitted changes or untracked files at build time.
package buildinfo

import (
	"runtime/debug"
	"sync"
)

// Info is the running binary's build. The zero value means unknown.
type Info struct {
	Revision  string // vcs.revision: the commit (empty = no VCS stamp)
	Time      string // vcs.time: the commit's time, RFC 3339
	Modified  bool   // vcs.modified: the working tree was not clean
	GoVersion string // the toolchain that built the binary
}

var read = sync.OnceValue(func() Info { return fromBuildInfo(debug.ReadBuildInfo()) })

// Read returns the running binary's build. The binary cannot change while it runs,
// so the result is computed once.
func Read() Info { return read() }

func fromBuildInfo(bi *debug.BuildInfo, ok bool) Info {
	if !ok || bi == nil {
		return Info{}
	}
	out := Info{GoVersion: bi.GoVersion}
	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs.revision":
			out.Revision = s.Value
		case "vcs.time":
			out.Time = s.Value
		case "vcs.modified":
			out.Modified = s.Value == "true"
		}
	}
	return out
}

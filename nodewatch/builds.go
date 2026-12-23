package nodewatch

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/version"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"
)

// GoReleasesURL lists the latest release of each supported major version of Go.
const GoReleasesURL = "https://go.dev/dl/?mode=json"

const (
	// mixedSettle is how long the nodes of one dp type may run different revisions
	// without any of them changing its own before that is told: a rollout replaces one
	// node at a time.
	mixedSettle = 2 * time.Hour
	// silentKeep is how long the last build of a node that is connected but reports none
	// is held for the one it runs: its first stat is on the way, or it is an agent that
	// does not report any.
	silentKeep = 10 * time.Minute
	// goReleasesTTL is how long a list of Go releases is used without asking again.
	goReleasesTTL = 6 * time.Hour
	// goReleasesRetry is how long after a failure it asks again.
	goReleasesRetry = time.Hour
	// goReleasesStale is how old the list may be before it is a finding that no newer
	// one can be had. Until then an outage of the server is not worth telling.
	goReleasesStale = 48 * time.Hour
	// goSupported is how many major versions of Go get fixes
	// (https://go.dev/doc/devel/release#policy).
	goSupported = 2

	checkGoReleases = "check:go_releases"
)

// BuildRule judges the builds that the nodes' agents report, of a node that is not
// connected the last one:
//
//   - build:mixed:<node>: the node runs another revision than most nodes of its dp type
//     (when no revision has most, than the newest commit). Only a type is compared:
//     agents of different types, and the control plane, are rolled out on their own.
//     Settling until no node of the type has changed its revision for mixedSettle.
//   - build:modified:<node>: the agent was built from a working tree that was not clean,
//     so its revision does not say what it runs.
//   - build:go:<version>: agents were built with a Go that has a newer minor release, or
//     that is no longer supported (Level 1). One finding for all of them: what
//     needs replacing is the toolchain they were built with. build:go:unknown if it is
//     not a version of a release.
//
// What an agent does not report is not judged. Not safe for concurrent use.
type BuildRule struct {
	// GoReleases returns the current Go releases ("go1.27.5"), of at least the
	// supported major versions. nil: the Go version is not judged.
	GoReleases func(context.Context) ([]string, error)

	known map[string]nodeBuild // by common name
	mix   map[string]mixState  // by dp type, while its nodes run different revisions

	latestGo   map[string]string // the latest release of each supported major version, by version.Lang
	latestGoAt time.Time
	goErr      error // of the last request, at goErrAt; nil: it worked
	goErrAt    time.Time
}

// mixState is which node runs what, and since when.
type mixState struct {
	runs  string
	since time.Time
}

type nodeBuild struct {
	CommonName   string `json:"common_name"`
	DpType       string `json:"dp_type"`
	Revision     string `json:"revision"`
	RevisionTime string `json:"revision_time"`
	Modified     bool   `json:"modified"`
	GoVersion    string `json:"go_version"`
	AppStatus    string `json:"app_status"`

	at time.Time // when it was last reported
}

// Check judges what node_list reports at now. That it cannot be read is CheckRules'
// finding, not this one's: the builds are then those of the last pass.
func (r *BuildRule) Check(ctx context.Context, now time.Time, call ToolCaller) []Finding {
	r.read(ctx, now, call)
	var out []Finding
	byType, byGo := map[string][]nodeBuild{}, map[string][]string{}
	for _, n := range r.known {
		if n.Revision != "" {
			byType[n.DpType] = append(byType[n.DpType], n)
			if n.Modified {
				out = append(out, buildFinding("modified:"+n.CommonName, 0,
					"node %s runs a build of %s from a working tree with uncommitted or untracked files", n.CommonName, shortRev(n.Revision)))
			}
		}
		if n.GoVersion != "" {
			v := goRelease(n.GoVersion)
			byGo[v] = append(byGo[v], n.CommonName)
		}
	}
	out = append(out, r.mixed(now, byType)...)
	if r.GoReleases != nil && len(byGo) > 0 {
		out = append(out, r.oldGo(ctx, now, byGo)...)
	}
	slices.SortFunc(out, func(a, b Finding) int { return cmp.Compare(a.Key, b.Key) })
	return out
}

// read brings known up to date with node_list, if that can be read.
func (r *BuildRule) read(ctx context.Context, now time.Time, call ToolCaller) {
	raw, err := call(ctx, "node_list")
	if err != nil {
		return
	}
	var nodes struct {
		Items []nodeBuild `json:"items"`
	}
	if json.Unmarshal([]byte(raw), &nodes) != nil {
		return
	}
	known := map[string]nodeBuild{}
	for _, n := range nodes.Items {
		n.at = now
		if n.Revision == "" && n.GoVersion == "" {
			last, ok := r.known[n.CommonName]
			if !ok || n.AppStatus != "NotConnected" && now.Sub(last.at) > silentKeep {
				continue
			}
			n = last
		}
		known[n.CommonName] = n
	}
	r.known = known
}

func buildFinding(key string, level int, format string, args ...any) Finding {
	return Finding{Key: "build:" + key, Level: level, Text: cutWords(fmt.Sprintf(format, args...), maxAlertText)}
}

func (r *BuildRule) mixed(now time.Time, byType map[string][]nodeBuild) []Finding {
	var out []Finding
	mix := map[string]mixState{}
	for dpType, nodes := range byType {
		count := map[string]int{}
		for _, n := range nodes {
			count[n.Revision]++
		}
		if len(count) < 2 {
			continue
		}
		slices.SortFunc(nodes, func(a, b nodeBuild) int { return cmp.Compare(a.CommonName, b.CommonName) })
		var runs strings.Builder
		for _, n := range nodes {
			fmt.Fprintf(&runs, "%s %s\n", n.CommonName, n.Revision)
		}
		state := r.mix[dpType]
		if state.runs != runs.String() {
			state = mixState{runs: runs.String(), since: now}
		}
		mix[dpType] = state
		usual := slices.MaxFunc(nodes, func(a, b nodeBuild) int {
			return cmp.Or(cmp.Compare(count[a.Revision], count[b.Revision]),
				commitTime(a).Compare(commitTime(b)), cmp.Compare(a.Revision, b.Revision))
		})
		for _, n := range nodes {
			if n.Revision == usual.Revision {
				continue
			}
			f := buildFinding("mixed:"+n.CommonName, 0, "node %s runs revision %s, but %d of the %d %s nodes run %s",
				n.CommonName, shortRev(n.Revision), count[usual.Revision], len(nodes), dpType, shortRev(usual.Revision))
			f.Settling = now.Sub(state.since) < mixedSettle
			out = append(out, f)
		}
	}
	r.mix = mix
	return out
}

// commitTime is the time of the commit n was built from; zero if it cannot be read.
func commitTime(n nodeBuild) time.Time {
	t, _ := time.Parse(time.RFC3339, n.RevisionTime)
	return t
}

// shortRev is rev for a notice. An agent reports it: what is no commit id is not shown.
func shortRev(rev string) string {
	if strings.Trim(rev, "0123456789abcdef") != "" {
		return "(not a commit id)"
	}
	return rev[:min(len(rev), 12)]
}

// goRelease returns the version in what a toolchain calls itself, without what follows
// it ("go1.27.4-X:nodwarf5"); "" if there is none. The result holds nothing but the
// version, whoever sent it.
func goRelease(reported string) string {
	v := reported
	if i := strings.IndexAny(v, " -"); i >= 0 {
		v = v[:i]
	}
	if len(v) > 20 || !version.IsValid(v) {
		return ""
	}
	return v
}

func (r *BuildRule) oldGo(ctx context.Context, now time.Time, byGo map[string][]string) []Finding {
	var out []Finding
	due := r.latestGo == nil || now.Sub(r.latestGoAt) >= goReleasesTTL
	if due && (r.goErr == nil || now.Sub(r.goErrAt) >= goReleasesRetry) {
		latest, err := r.readGoReleases(ctx)
		if err == nil {
			r.latestGo, r.latestGoAt = latest, now
		}
		r.goErr, r.goErrAt = err, now
	}
	if r.goErr != nil && (r.latestGo == nil || now.Sub(r.latestGoAt) >= goReleasesStale) {
		out = append(out, Finding{Key: checkGoReleases, Text: cutWords(fmt.Sprintf(
			"check go_releases failed, a newer Go than the agents were built with may go unnoticed: %v", r.goErr), maxAlertText)})
	}
	if r.latestGo == nil {
		return out
	}
	supported := slices.SortedFunc(maps.Keys(r.latestGo), version.Compare)
	for v, nodes := range byGo {
		slices.Sort(nodes)
		lang := version.Lang(v)
		on := fmt.Sprintf("%d agent(s): %s", len(nodes), strings.Join(nodes, ", "))
		switch latest := r.latestGo[lang]; {
		case lang == "":
			out = append(out, buildFinding("go:unknown", 0, "a Go that is not a release, so its fixes are unknown, built %s", on))
		case latest != "" && version.Compare(v, latest) < 0:
			out = append(out, buildFinding("go:"+v, 0, "%s lacks the fixes of %s; it built %s", v, latest, on))
		case version.Compare(lang, supported[0]) < 0:
			out = append(out, buildFinding("go:"+v, 1, "%s is no longer supported (the oldest that is: %s); it built %s", v, supported[0], on))
		}
		// Anything else is as new as the list, or newer.
	}
	return out
}

// readGoReleases returns the latest release of each supported major version.
func (r *BuildRule) readGoReleases(ctx context.Context) (map[string]string, error) {
	releases, err := r.GoReleases(ctx)
	if err != nil {
		return nil, err
	}
	latest := map[string]string{}
	for _, v := range releases {
		v = goRelease(v)
		if lang := version.Lang(v); lang != "" && version.Compare(v, latest[lang]) > 0 {
			latest[lang] = v
		}
	}
	// With fewer, every older Go would pass for unsupported.
	if len(latest) < goSupported {
		return nil, fmt.Errorf("the list has releases of %d major version(s), want %d", len(latest), goSupported)
	}
	langs := slices.SortedFunc(maps.Keys(latest), version.Compare)
	for _, old := range langs[:len(langs)-goSupported] {
		delete(latest, old)
	}
	return latest, nil
}

// HTTPGoReleases returns a func that reads the stable releases from url, which answers
// as GoReleasesURL does.
func HTTPGoReleases(url string) func(context.Context) ([]string, error) {
	client := &http.Client{Timeout: 10 * time.Second} // the other rules wait for it
	return func(ctx context.Context) ([]string, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		var list []struct {
			Version string `json:"version"`
			Stable  bool   `json:"stable"`
		}
		if json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&list) != nil {
			return nil, errors.New("unparseable list") // not its content: it is a stranger's
		}
		var out []string
		for _, e := range list {
			if e.Stable {
				out = append(out, e.Version)
			}
		}
		return out, nil
	}
}

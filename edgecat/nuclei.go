package edgecat

import (
	"encoding/json"
	"io"
	"net/url"
	"regexp"
	"strings"

	"github.com/goccy/go-yaml"
)

// NucleiRef is one request path of a nuclei template: what a scanner using it
// sends, and the matchers that make it call the target vulnerable.
type NucleiRef struct {
	ID, Name, Severity string
	Tags               []string
	Method, PathLike   string // PathLike: a LIKE pattern, {{...}} variables as %
	Matchers           json.RawMessage
}

type nucleiTemplate struct {
	ID   string `yaml:"id"`
	Info struct {
		Name     string `yaml:"name"`
		Severity string `yaml:"severity"`
		Tags     any    `yaml:"tags"`
	} `yaml:"info"`
	HTTP     []nucleiRequest `yaml:"http"`
	Requests []nucleiRequest `yaml:"requests"`
}

type nucleiRequest struct {
	Method    string   `yaml:"method"`
	Path      []string `yaml:"path"`
	Raw       []string `yaml:"raw"`
	Condition string   `yaml:"matchers-condition"`
	Matchers  []any    `yaml:"matchers"`
}

// ParseNucleiTarball reads a nuclei-templates archive (GitHub tarball). A
// template's paths that are only / or variables (a root read judged on the body)
// are left out and counted in skipped, as are templates that do not parse.
func ParseNucleiTarball(r io.Reader) (refs []NucleiRef, skipped int, err error) {
	err = walkTarball(r, func(name string) bool {
		return strings.HasSuffix(name, ".yaml") || strings.HasSuffix(name, ".yml")
	}, func(name string, body []byte) error {
		var tpl nucleiTemplate
		if yaml.Unmarshal(body, &tpl) != nil || tpl.ID == "" {
			return nil
		}
		for _, req := range append(tpl.HTTP, tpl.Requests...) {
			// The condition travels with the matchers: nuclei's default is "or"
			// (any one matcher), "and" needs every one.
			cond := req.Condition
			if cond == "" {
				cond = "or"
			}
			matchers, _ := json.Marshal(map[string]any{"condition": cond, "matchers": req.Matchers})
			add := func(method, p string) {
				like, ok := pathLike(p)
				if !ok {
					skipped++
					return
				}
				refs = append(refs, NucleiRef{ID: tpl.ID, Name: tpl.Info.Name, Severity: tpl.Info.Severity,
					Tags: nucleiTags(tpl.Info.Tags), Method: strings.ToUpper(method), PathLike: like, Matchers: matchers})
			}
			for _, p := range req.Path {
				method := req.Method
				if method == "" {
					method = "GET"
				}
				if rest, ok := cutBaseURL(p); ok {
					add(method, rest)
				}
			}
			for _, raw := range req.Raw {
				if method, p, ok := rawRequestLine(raw); ok {
					add(method, p)
				}
			}
		}
		return nil
	})
	return refs, skipped, err
}

func nucleiTags(v any) []string {
	var out []string
	switch t := v.(type) {
	case string:
		for _, s := range strings.Split(t, ",") {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
	case []any:
		for _, s := range t {
			if str, ok := s.(string); ok {
				out = append(out, str)
			}
		}
	}
	return out
}

// cutBaseURL removes the template's URL variable; a path that is not under it
// (another host, a bare hostname) is not one this edge would see as a path.
func cutBaseURL(p string) (string, bool) {
	for _, base := range []string{"{{BaseURL}}", "{{RootURL}}"} {
		if rest, ok := strings.CutPrefix(p, base); ok {
			return rest, true
		}
	}
	return "", false
}

// rawRequestLine returns the method and path of a raw request's request line,
// skipping nuclei's @annotations.
func rawRequestLine(raw string) (string, string, bool) {
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "@") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 2 {
			return "", "", false
		}
		return strings.ToUpper(f[0]), f[1], true
	}
	return "", "", false
}

var nucleiVar = regexp.MustCompile(`\{\{[^}]*\}\}`)

// minLeadingWildcardLiteral: a pattern that starts with a variable matches any
// path ending in its literal part; below this many literal characters (such as
// /{{x}}.php) it would claim nearly every request and hide real unknowns.
const minLeadingWildcardLiteral = 8

// pathLike turns a template path (query dropped: targets are keyed without it)
// into a LIKE pattern. Literal parts are percent-decoded, as popcache records
// the decoded path. ok is false for a path that is only / and variables, or one
// too loose to identify anything.
func pathLike(p string) (string, bool) {
	p, _, _ = strings.Cut(p, "?")
	var b strings.Builder
	literal := 0
	lit := func(s string) {
		if d, err := url.PathUnescape(s); err == nil {
			s = d
		}
		literal += len(strings.ReplaceAll(s, "/", ""))
		b.WriteString(likeEscape(s))
	}
	last := 0
	for _, loc := range nucleiVar.FindAllStringIndex(p, -1) {
		lit(p[last:loc[0]])
		b.WriteString("%")
		last = loc[1]
	}
	lit(p[last:])
	like := b.String()
	if literal == 0 {
		return "", false
	}
	if strings.HasPrefix(strings.TrimLeft(like, "/"), "%") && literal < minLeadingWildcardLiteral {
		return "", false
	}
	if !strings.HasPrefix(like, "/") && !strings.HasPrefix(like, "%") {
		like = "/" + like
	}
	return like, true
}

func likeEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

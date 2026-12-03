package edgecat

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestParseNucleiPaths(t *testing.T) {
	r := tarball(t, map[string]string{
		"http/exposures/env.yaml": `id: env-file
info:
  name: Env File
  severity: high
  tags: exposure,config
http:
  - method: GET
    path:
      - "{{BaseURL}}/.env"
      - "{{BaseURL}}/api/{{id}}/x_y?debug=1"
    matchers-condition: and
    matchers:
      - type: word
        words: ["APP_KEY="]
`,
		"http/technologies/root.yaml": `id: root-page
info: {name: Root, severity: info, tags: [tech]}
http:
  - method: GET
    path: ["{{BaseURL}}", "{{BaseURL}}/"]
    matchers: [{type: status, status: [200]}]
`,
		"http/cves/raw.yaml": `id: raw-cgi
info: {name: Raw, severity: critical}
requests:
  - raw:
      - |
        @Host: {{Hostname}}
        POST /cgi-bin/x HTTP/1.1
        Host: {{Hostname}}

        a=b
    matchers: [{type: status, status: [200]}]
`,
		"http/vulns/traversal.yaml": `id: traversal
info: {name: T, severity: high}
http:
  - method: GET
    path:
      - "{{BaseURL}}/%2e%2e/%2e%2e/etc/passwd"
      - "{{BaseURL}}/{{randstr}}.php"
      - "{{BaseURL}}/{{p}}/wp-config.php.bak"
    matchers: [{type: regex, regex: ["root:.*:0:0:"]}]
`,
		"README.md": "not a template",
	})
	refs, skipped, err := ParseNucleiTarball(r)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]NucleiRef{}
	for _, ref := range refs {
		got[ref.Method+" "+ref.PathLike] = ref
	}
	env, ok := got["GET /.env"]
	if !ok || env.ID != "env-file" || env.Severity != "high" || strings.Join(env.Tags, ",") != "exposure,config" {
		t.Fatalf("env ref: %+v (all %v)", env, got)
	}
	// The condition travels with the matchers: "and" means every one must hold.
	var m struct {
		Condition string           `json:"condition"`
		Matchers  []map[string]any `json:"matchers"`
	}
	if err := json.Unmarshal(env.Matchers, &m); err != nil || m.Condition != "and" || len(m.Matchers) != 1 || m.Matchers[0]["type"] != "word" {
		t.Fatalf("matchers %s: %v", env.Matchers, err)
	}
	// Percent-encoded literals are compared decoded, as popcache records paths.
	if _, ok := got["GET /../../etc/passwd"]; !ok {
		t.Errorf("encoded traversal path not decoded: %v", got)
	}
	// A leading variable with a short literal (matches nearly everything) is left
	// out; a leading variable with a long, specific literal is kept.
	if _, ok := got["GET /%.php"]; ok {
		t.Errorf("loose pattern kept: %v", got)
	}
	if _, ok := got["GET /%/wp-config.php.bak"]; !ok {
		t.Errorf("specific pattern with a leading variable dropped: %v", got)
	}
	if _, ok := got[`GET /api/%/x\_y`]; !ok {
		t.Errorf("variable path not turned into a LIKE pattern: %v", got)
	}
	if _, ok := got["POST /cgi-bin/x"]; !ok {
		t.Errorf("raw request not read: %v", got)
	}
	if len(refs) != 5 || skipped != 3 {
		t.Fatalf("refs=%d skipped=%d: %v", len(refs), skipped, got)
	}
}

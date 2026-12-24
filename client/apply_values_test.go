package client

import (
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"
)

// parseOne parses a one-entry document of resource whose body is the given yaml lines.
func parseOne(t *testing.T, resource, body string) (map[string]string, error) {
	t.Helper()
	doc := "- resource: " + resource + "\n"
	for _, l := range strings.Split(strings.TrimRight(body, "\n"), "\n") {
		doc += "  " + l + "\n"
	}
	parsed, err := ParseApplyEntries([]byte(doc))
	// --validate must judge every document the way the parse does.
	if probs := ValidateConfig([]byte(doc)); (len(probs) == 0) != (err == nil) {
		t.Fatalf("ValidateConfig says %v, ParseApplyEntries says %v, for\n%s", probs, err, doc)
	}
	if err != nil {
		return nil, err
	}
	if len(parsed) != 1 {
		t.Fatalf("got %d entries for\n%s", len(parsed), doc)
	}
	return parsed[0].Args, nil
}

// A string arg gets the characters the document has, not the yaml value they resolve
// to, printed back.
func TestApplyStringArgKeepsItsSpelling(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"float with a trailing zero", "1.10", "1.10"},
		{"float with an exponent", "1.5e3", "1.5e3"},
		{"integer with an exponent", "1e3", "1e3"},
		{"leading zero", "0123", "0123"},
		{"leading zero, not octal", "0189", "0189"},
		{"hex", "0x1F", "0x1F"},
		{"octal", "0o17", "0o17"},
		{"binary", "0b11", "0b11"},
		{"underscores", "1_000", "1_000"},
		{"plus sign", "+5", "+5"},
		{"past 2^64", "123456789012345678901234567890", "123456789012345678901234567890"},
		{"plain integer", "1400", "1400"},
		{"bool in another case", "True", "True"},
		{"infinity", ".inf", ".inf"},
		{"nan", ".NaN", ".NaN"},
		{"date", "2026-01-02", "2026-01-02"},
		{"plain string", "abc", "abc"},
		{"before a comment", "1.10  # note", "1.10"},
		{"double quoted", `"1.10"`, "1.10"},
		{"single quoted", `'null'`, "null"},
		{"empty string", `""`, ""},
		{"block scalar", "|-\n    1.10\n    2", "1.10\n2"},
		{"str tag", "!!str 1.10", "1.10"},
		{"str tag before an anchor", "!!str &a 1.10", "1.10"},
		{"str tag after an anchor", "&a !!str 1.10", "1.10"},
		{"anchored", "&a 1.10", "1.10"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args, err := parseOne(t, "workload-secret", "name: s\nvalue: "+tc.in)
			if err != nil {
				t.Fatalf("refused: %v", err)
			}
			if args["value"] != tc.want {
				t.Fatalf("value: %s arrives as %q, want %q", tc.in, args["value"], tc.want)
			}
		})
	}
}

// Null is neither an empty string nor the word: no arg type takes it. The refusal does
// not repeat values, which may be secrets.
func TestApplyRefusesValuesOfAnotherShape(t *testing.T) {
	cases := []struct{ name, resource, body, arg string }{
		{"null for a string", "workload-secret", "name: s\nvalue: null", "value"},
		{"tilde for a string", "workload-secret", "name: s\nvalue: ~", "value"},
		{"nothing for a string", "workload-secret", "value:\nname: s", "value"},
		{"null for a list", "open-port", "acl_name: a\nports: null", "ports"},
		{"null for a number", "popcache-config", "name: a\nhttp_port: null", "http_port"},
		{"null for a bool", "vip", "vip: 192.0.2.10\nicmp_echo: null", "icmp_echo"},
		{"sequence for a string", "workload-secret", "name: s\nvalue: [hunter2]", "value"},
		{"mapping for a string", "workload-secret", "name: s\nvalue: {a: hunter2}", "value"},
		{"mapping for a list", "open-port", "acl_name: a\nports: {tcp: 80}", "ports"},
		{"sequence for a number", "popcache-config", "name: a\nhttp_port: [80]", "http_port"},
		{"null in a list", "open-port", "acl_name: a\nports: [tcp:80, null]", "ports"},
		{"empty item in a list", "open-port", "acl_name: a\nports:\n  - tcp:80\n  -", "ports"},
		{"list in a list", "open-port", "acl_name: a\nports: [[tcp:80]]", "ports"},
		{"mapping in a list", "container", "name: a\nenv: [{A: b}]", "env"},
		{"binary tag", "workload-secret", "name: s\nvalue: !!binary aGk=", "value"},
		{"malformed JSON list", "open-port", "acl_name: a\nports: '[\"tcp:80\"'", "ports"},
		{"malformed JSON list with a secret", "container", "name: a\nenv: '[\"P=hunter2\"'", "env"},
		{"null in a JSON list", "open-port", "acl_name: a\nports: '[\"tcp:80\", null]'", "ports"},
		{"underscores in a number", "popcache-config", "name: a\nhttp_port: 8_080", "http_port"},
		{"plus sign on a number", "popcache-config", "name: a\nhttp_port: +80", "http_port"},
		{"binary for a number", "popcache-config", "name: a\nhttp_port: 0b101", "http_port"},
		{"bool with a space", "vip", "vip: 192.0.2.10\nicmp_echo: \"true \"", "icmp_echo"},
		{"JSON list of numbers", "open-port", "acl_name: a\nports: '[80]'", "ports"},
		{"negative uint32", "popcache-config", "name: a\nhttp_port: -1", "http_port"},
		{"fraction", "popcache-config", "name: a\nhttp_port: 80.0", "http_port"},
		{"word for a number", "popcache-config", "name: a\nhttp_port: http", "http_port"},
		{"empty string for a number", "popcache-config", "name: a\nhttp_port: \"\"", "http_port"},
		{"hex for a number", "popcache-config", "name: a\nhttp_port: 0x1F", "http_port"},
		{"negative uint64", "container", "name: a\nmemory_limit_bytes: -1", "memory_limit_bytes"},
		{"uint64 past what the dispatch binds", "container", "name: a\nmemory_limit_bytes: 9223372036854775808", "memory_limit_bytes"},
		{"yaml 1.1 bool", "vip", "vip: 192.0.2.10\nicmp_echo: yes", "icmp_echo"},
		{"number for a bool", "vip", "vip: 192.0.2.10\nicmp_echo: 1", "icmp_echo"},
		{"quoted null for a bool", "vip", "vip: 192.0.2.10\nicmp_echo: \"null\"", "icmp_echo"},
		{"empty string for a bool", "vip", "vip: 192.0.2.10\nicmp_echo: \"\"", "icmp_echo"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args, err := parseOne(t, tc.resource, tc.body)
			if err == nil {
				t.Fatalf("accepted as %q", args[tc.arg])
			}
			if !strings.Contains(err.Error(), tc.arg) {
				t.Fatalf("error %q does not name the arg %s", err, tc.arg)
			}
			if strings.Contains(err.Error(), "hunter2") {
				t.Fatalf("error %q repeats the value", err)
			}
		})
	}
}

// A []string arg is the same arg as a yaml sequence and as the JSON string.
func TestApplyListArgFromSequenceOrJSON(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"flow sequence", "[tcp:80, udp:53]", `["tcp:80","udp:53"]`},
		{"block sequence", "\n  - tcp:80\n  - udp:53", `["tcp:80","udp:53"]`},
		{"JSON string", `'["tcp:80","udp:53"]'`, `["tcp:80","udp:53"]`},
		{"items keep their spelling", "[-p, 0123, 1.10, True]", `["-p","0123","1.10","True"]`},
		{"items JSON would escape", `["a<b&c", "x,y", 'say "hi"']`, `["a<b&c","x,y","say \"hi\""]`},
		{"empty sequence", "[]", "[]"},
		{"empty item, quoted", `[""]`, `[""]`},
		{"comma-separated", "tcp:80,udp:53", "tcp:80,udp:53"},
		{"empty string clears", `""`, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args, err := parseOne(t, "open-port", "acl_name: a\nports: "+tc.in)
			if err != nil {
				t.Fatalf("refused: %v", err)
			}
			if args["ports"] != tc.want {
				t.Fatalf("ports arrives as %s, want %s", args["ports"], tc.want)
			}
		})
	}
}

func TestApplyNumberAndBoolArgs(t *testing.T) {
	args, err := parseOne(t, "popcache-config",
		"name: a\nhttp_port: 8080\nhttps_port: \"8443\"\nqlog_enabled: True\nexpect_absent: \"false\"\nexpect_revision: 9223372036854775807")
	if err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]string{
		"http_port": "8080", "https_port": "8443", "qlog_enabled": "true",
		"expect_absent": "false", "expect_revision": "9223372036854775807",
	} {
		if args[k] != want {
			t.Errorf("%s = %q, want %q", k, args[k], want)
		}
	}
}

// A number arg with a leading zero is decimal, as in YAML 1.2 and as a --flag: the
// dispatch parses it in base 10. go-yaml alone reads it as octal.
func TestApplyNumberWithLeadingZeroIsDecimal(t *testing.T) {
	args, err := parseOne(t, "popcache-config", "name: a\nhttp_port: 0123")
	if err != nil {
		t.Fatal(err)
	}
	if args["http_port"] != "0123" {
		t.Fatalf("http_port = %q, want 0123", args["http_port"])
	}
}

// An alias stands for the last definition of its anchor before it, wherever the two
// stand: go-yaml's decoder takes the last definition in the document when the anchor and
// the alias decode into different types (a key and a value, an entry and an item).
func TestApplyAliasTakesTheDefinitionBeforeIt(t *testing.T) {
	cases := []struct {
		name, doc string
		want      []map[string]string
	}{
		{"value into a list", `
- {resource: open-port, acl_name: &x one, ports: [*x]}
- {resource: open-port, acl_name: &x two, ports: [*x]}
`, []map[string]string{
			{"acl_name": "one", "ports": `["one"]`},
			{"acl_name": "two", "ports": `["two"]`},
		}},
		{"key into a value", `
- resource: workload-secret
  &k name: s
  value: *k
- resource: workload-secret
  name: s2
  value: &k other
`, []map[string]string{
			{"name": "s", "value": "name"},
			{"name": "s2", "value": "other"},
		}},
		{"merge", `
- &b {resource: vip, vip: 192.0.2.1}
- <<: *b
- &b {resource: vip, vip: 192.0.2.2}
- <<: *b
`, []map[string]string{
			{"vip": "192.0.2.1"}, {"vip": "192.0.2.1"}, {"vip": "192.0.2.2"}, {"vip": "192.0.2.2"},
		}},
		{"redefined inside its own value", "- {resource: open-port, acl_name: a, ports: &p [&p x, *p]}",
			[]map[string]string{{"acl_name": "a", "ports": `["x","x"]`}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parsed, err := ParseApplyEntries([]byte(tc.doc))
			if err != nil {
				t.Fatal(err)
			}
			if len(parsed) != len(tc.want) {
				t.Fatalf("got %d entries, want %d", len(parsed), len(tc.want))
			}
			for i, w := range tc.want {
				if !maps.Equal(parsed[i].Args, w) {
					t.Errorf("entry %d = %v, want %v", i, parsed[i].Args, w)
				}
			}
		})
	}
}

// A merge key adds what the entry does not have: the entry's own keys win, before or
// after it, and of several sources the first (https://yaml.org/type/merge.html).
func TestApplyMergeKeyPrecedence(t *testing.T) {
	const bases = "- &a {resource: mtu, node: a, mtu: 1}\n- &b {resource: mtu, node: b, expect_revision: 2}\n"
	for _, tc := range []struct {
		name, entry string
		want        map[string]string
	}{
		{"own key after", "{<<: *a, node: own}", map[string]string{"node": "own", "mtu": "1"}},
		{"own key before", "{node: own, <<: *a}", map[string]string{"node": "own", "mtu": "1"}},
		{"several sources", "{<<: [*b, *a]}", map[string]string{"node": "b", "mtu": "1", "expect_revision": "2"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parsed, err := ParseApplyEntries([]byte(bases + "- " + tc.entry + "\n"))
			if err != nil {
				t.Fatal(err)
			}
			if got := parsed[2].Args; !maps.Equal(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

// Aliases that have no end, or that multiply, get an answer: a refusal, or the entries.
func TestApplyAliasesTerminate(t *testing.T) {
	merges := "- &m0 {resource: vip, vip: 192.0.2.1}\n"
	for i := 1; i <= 60; i++ {
		merges += fmt.Sprintf("- &m%d {<<: [*m%d, *m%d]}\n", i, i-1, i-1)
	}
	list := func(ports string) string {
		return "- {resource: open-port, acl_name: a, ports: " + ports + "}\n"
	}
	for _, tc := range []struct{ name, doc, want string }{
		{"one self alias", list("&p [tcp:80, *p]"), "*p is inside"},
		{"two self aliases", list("&p [*p, *p]"), "*p is inside"},
		{"nested self aliases", list("&p [[*p], {a: *p}]"), "*p is inside"},
		{"self merge", "- &b {resource: vip, <<: *b}\n", "*b is inside"},
		{"two anchors, one redefined", "- &b {resource: vip, vip: 192.0.2.1}\n" +
			"- {resource: open-port, acl_name: &a [*b, *b], ports: &b [*a, *a]}\n", "acl_name: a sequence"},
		{"doubling merges", merges, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			done := make(chan []string, 1)
			go func() { done <- ValidateConfig([]byte(tc.doc)) }()
			select {
			case probs := <-done:
				if tc.want == "" && len(probs) == 0 {
					return
				}
				if len(probs) != 1 || tc.want == "" || !strings.Contains(probs[0], tc.want) {
					t.Errorf("problems %q, want %q", probs, tc.want)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("no answer in 5s")
			}
		})
	}
}

// No refusal, of a value or of the yaml itself, repeats what may be a secret: an
// unquoted one can start with a character yaml gives a meaning.
func TestApplyErrorsDoNotRepeatValues(t *testing.T) {
	for _, v := range []string{
		"!hunter2", "!hunter2 x", "!!hunter2 x", "*hunter2", "&hunter2", "|hunter2", ">hunter2",
		"@hunter2", "`hunter2", "%hunter2", "{hunter2", "[hunter2", "{hunter2}", "[hunter2]",
		`"hunter2`, "'hunter2", `"hunter2" x`, `"\hunter2"`, "hunter2: x", "a: hunter2", "]hunter2",
	} {
		doc := "- resource: workload-secret\n  name: s\n  value: " + v + "\n"
		probs := ValidateConfig([]byte(doc))
		if len(probs) == 0 {
			if parsed, err := ParseApplyEntries([]byte(doc)); err != nil || parsed[0].Args["value"] != v {
				t.Errorf("value: %s is accepted as something else", v)
			}
			continue
		}
		if strings.Contains(strings.Join(probs, "\n"), "hunter2") {
			t.Errorf("value: %s: %q repeats it", v, probs)
		}
	}
	for _, flow := range []string{
		"{resource: workload-secret, name: s, value: abc,hunter2}",
		"{resource: workload-secret, name: s, value: abc,hunter2,hunter2}",
		"{resource: container, name: a, env: [A=b], P=hunter2}",
	} {
		probs := ValidateConfig([]byte("- " + flow + "\n"))
		if len(probs) != 1 || strings.Contains(probs[0], "hunter2") {
			t.Errorf("%s: problems %q, want one without the value", flow, probs)
		}
	}
	if probs := ValidateConfig([]byte(`- {resource: vip, vip: "\qx"}`)); len(probs) != 1 || strings.Contains(probs[0], "'q'") {
		t.Errorf("a bad escape: problems %q, want one without its character", probs)
	}
	_, err := parseOne(t, "workload-secret", "name: s\nvalue: !hunter2")
	if err == nil || !strings.Contains(err.Error(), "quote") {
		t.Errorf("err = %v, want the advice to quote", err)
	}
}

// What is not a list of mappings with distinct keys is refused; an empty document has no
// entries.
func TestApplyDocumentShape(t *testing.T) {
	for _, tc := range []struct{ doc, want string }{
		{"", ""},
		{"# only a comment\n", ""},
		{"---\n", ""},
		{"null\n", ""},
		{"[]\n", ""},
		{"---\n- {resource: vip, vip: 192.0.2.1}\n", ""},
		{"---\n- {resource: vip, vip: 192.0.2.1}\n---\n# end\n", ""},
		{"- {resource: vip, vip: a}\n---\n- {resource: vip, vip: b}\n", "second yaml document"},
		{"null\n---\n- {resource: vip, nope: a}\n", `unknown arg "nope"`},
		{"---\n# c\n---\n- {resource: vip, vip: a}\n", "line 4"},
		{"- {resource: vip, vip: a}\n---\n---\n- {resource: vip, vip: b}\n", "line 4"},
		{"- {resource: vip, vip: a}\n---\n---\n", ""},
		{"resource: vip\nvip: 192.0.2.1\n", "list"},
		{"text\n", "list"},
		{"- vip\n", "entry 0"},
		{"- [vip]\n", "entry 0"},
		{"-\n", "entry 0"},
		{"- {resource: vip, vip: a, vip: b}\n", "already defined"},
		{"- {resource: vip, &k vip: a, *k : b}\n", "vip"},
		{"- {resource: vip, <<: x}\n", "entry 0"},
		{"- {resource: vip, vip: *none}\n", "not defined"},
		{"- {resource: vip, vip: [}\n", "line 1"},
	} {
		probs := ValidateConfig([]byte(tc.doc))
		if tc.want == "" && len(probs) != 0 || tc.want != "" && (len(probs) != 1 || !strings.Contains(probs[0], tc.want)) {
			t.Errorf("%q: problems %q, want %q", tc.doc, probs, tc.want)
		}
	}
}

// Anchors, aliases and merge keys give the value they stand for, with its spelling.
func TestApplyResolvesAliases(t *testing.T) {
	parsed, err := ParseApplyEntries([]byte(`
- &base
  resource: open-port
  acl_name: &v 1.10
  ports: &p [tcp:80, &q 0123]
- resource: open-port
  acl_name: *v
  ports: *p
- resource: open-port
  acl_name: b
  ports: [*q, *v]
- <<: *base
  expect_revision: 7
`))
	if err != nil {
		t.Fatal(err)
	}
	want := []map[string]string{
		{"acl_name": "1.10", "ports": `["tcp:80","0123"]`},
		{"acl_name": "1.10", "ports": `["tcp:80","0123"]`},
		{"acl_name": "b", "ports": `["0123","1.10"]`},
		{"acl_name": "1.10", "ports": `["tcp:80","0123"]`, "expect_revision": "7"},
	}
	if len(parsed) != len(want) {
		t.Fatalf("got %d entries, want %d", len(parsed), len(want))
	}
	for i, w := range want {
		if len(parsed[i].Args) != len(w) {
			t.Errorf("entry %d = %v, want %v", i, parsed[i].Args, w)
		}
		for k, v := range w {
			if parsed[i].Args[k] != v {
				t.Errorf("entry %d %s = %q, want %q", i, k, parsed[i].Args[k], v)
			}
		}
	}
}

// The skeleton --apply-schema prints is itself a valid document.
func TestApplyExampleValidates(t *testing.T) {
	if probs := ValidateConfig([]byte(ApplyExample())); len(probs) != 0 {
		t.Fatalf("ApplyExample does not validate: %v", probs)
	}
}

// A value refused in a later entry stops the apply before the first entry is sent
// (src is nil: sending would panic).
func TestApplyConfigSendsNothingFromAnInvalidDocument(t *testing.T) {
	doc := "- resource: vip\n  vip: 192.0.2.10\n- resource: vip\n  vip: null\n"
	res, err := ApplyConfig(t.Context(), nil, []byte(doc))
	if err == nil || !strings.Contains(err.Error(), "entry 1") {
		t.Fatalf("err = %v, want entry 1 refused", err)
	}
	if len(res) != 0 {
		t.Fatalf("%d entries were applied", len(res))
	}
}

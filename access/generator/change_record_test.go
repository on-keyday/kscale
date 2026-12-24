package generator

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

// gateSource returns the generated gate of the one resource res expands to.
func gateSource(t *testing.T, res ResourceTemplate) string {
	t.Helper()
	res.Kind, res.RpcService = "resource", true
	d := &Definition{ResourceFile: ResourceFile{Resources: []ResourceTemplate{res}}}
	d.ExpandResourceSchemas()
	files := GenerateGatedAdapters(&Input{Definition: d})
	if len(files) != 1 {
		t.Fatalf("%d gate files, want 1", len(files))
	}
	return files[0].Content
}

// methodBody returns the source of one generated method.
func methodBody(t *testing.T, src, method string) string {
	t.Helper()
	m := regexp.MustCompile(`(?s)\nfunc \(s \*\w+\) ` + method + `\(.*?\n}\n`).FindString(src)
	if m == "" {
		t.Fatalf("no method %s in:\n%s", method, src)
	}
	return m
}

func TestGateRecordsChanges(t *testing.T) {
	src := gateSource(t, ResourceTemplate{
		Name: "thing",
		Schema: &ResourceSchema{
			Key: "name", Declarative: true, GeneratedStore: true,
			Verbs:  []string{"apply", "get", "list", "delete"},
			Fields: []ActionArg{{Name: "name", Type: "string"}, {Name: "password", Type: "string", Sensitive: true}},

			SecretStatusAfter: "revision",
		},
		Actions: []Action{{Name: "poke", Args: []ActionArg{{Name: "node", Type: "string"}, {Name: "id", Type: "uint32"}}, AuditKey: StringOrArray{"node", "id"}}},
	})
	for method, want := range map[string][]string{
		"Apply": {`Resource: "thing", Action: "apply", Key: req.Name, ExpectRevision: req.ExpectRevision, ExpectAbsent: req.ExpectAbsent`, "change.Revision = resp.Revision", "change.Secrets = resp.SecretStatus"},
		// The delete response carries no revision.
		"Delete": {`Resource: "thing", Action: "delete", Key: req.Name, ExpectRevision: req.ExpectRevision`},
		"Poke":   {`Resource: "thing", Action: "poke", Key: req.Node + "/" + fmt.Sprint(req.Id)`},
	} {
		body := methodBody(t, src, method)
		for _, w := range append(want, "defer func() { recordChange(ctx, s.Audit, &change, err) }()", "startChange(ctx, s.Audit, &change)\n  resp, err = s.Inner.", "change.Outcome = changeOutcome(err)") {
			if !strings.Contains(body, w) {
				t.Errorf("%s lacks %q:\n%s", method, w, body)
			}
		}
	}
	for _, method := range []string{"Get", "List"} {
		if body := methodBody(t, src, method); strings.Contains(body, "recordChange") {
			t.Errorf("%s only reads, but records a change:\n%s", method, body)
		}
	}
	if strings.Contains(src, "Password") {
		t.Errorf("the gate touches the sensitive field:\n%s", src)
	}
}

// apply_audit_key changes what an apply is recorded with, and nothing else.
func TestApplyAuditKey(t *testing.T) {
	src := gateSource(t, ResourceTemplate{
		Name: "thing",
		Schema: &ResourceSchema{
			Key: "name", Declarative: true, GeneratedStore: true,
			Verbs:         []string{"apply", "get", "list", "delete"},
			Fields:        []ActionArg{{Name: "name", Type: "string"}, {Name: "role", Type: "string"}},
			ApplyAuditKey: StringOrArray{"name", "role"},
		},
	})
	for method, want := range map[string]string{
		"Apply":  `Action: "apply", Key: req.Name + "/" + req.Role, `,
		"Delete": `Action: "delete", Key: req.Name, `,
	} {
		if body := methodBody(t, src, method); !strings.Contains(body, want) {
			t.Errorf("%s lacks %q:\n%s", method, want, body)
		}
	}
}

func TestAuditKeyMustBeAKnownNonSensitiveArg(t *testing.T) {
	for _, key := range []string{"token", "nope"} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("audit_key %q accepted", key)
				}
			}()
			gateSource(t, ResourceTemplate{Name: "thing", Actions: []Action{{
				Name: "revoke", Args: []ActionArg{{Name: "token", Type: "string", Sensitive: true}}, AuditKey: StringOrArray{key},
			}}})
		}()
	}
}

// Every shipped action that changes something is recorded with the object it
// changed, except the ones listed here. An action that only reads belongs in
// readOnlyActions instead.
func TestShippedChangesHaveAnAuditKey(t *testing.T) {
	keyless := []string{
		"certificate.garbage_collect", // acts on whatever has expired
	}
	d := loadRealDefinition(t)
	var got []string
	for i := range d.Resources {
		r := &d.Resources[i]
		if !r.generatesGate() {
			continue
		}
		for _, a := range r.rpcActions() {
			if !r.recordsChange(&a) {
				continue
			}
			if auditKeyExpr(r, &a) == "" {
				got = append(got, r.Name+"."+a.Name)
			}
		}
	}
	slices.Sort(got)
	slices.Sort(keyless)
	if !slices.Equal(got, keyless) {
		t.Errorf("changes recorded without a key: %v, want %v", got, keyless)
	}
}

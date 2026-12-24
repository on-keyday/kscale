package generator

import (
	"bytes"
	"go/format"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/goccy/go-yaml"
)

func argNames(args []ActionArg) []string {
	out := make([]string, len(args))
	for i, a := range args {
		out[i] = a.Name
	}
	return out
}

func actionByName(t *testing.T, r *ResourceTemplate, name string) Action {
	t.Helper()
	for _, a := range r.Actions {
		if a.Name == name {
			return a
		}
	}
	t.Fatalf("no %s action on %s", name, r.Name)
	return Action{}
}

// A generated declarative store's object gains the CP-assigned revision, apply takes
// expect_revision/expect_absent and delete expect_revision — appended after the
// declared fields, so the proto numbers of those do not move. A store that is not
// generated is left as it was.
func TestExpandAddsRevisionToGeneratedStores(t *testing.T) {
	fields := []ActionArg{{Name: "name", Type: "string"}, {Name: "text", Type: "string"}}
	def := &Definition{ResourceFile: ResourceFile{Resources: []ResourceTemplate{
		{Name: "gen_res", Schema: &ResourceSchema{Key: "name", Fields: fields, Declarative: true, GeneratedStore: true, Verbs: []string{"apply", "get", "list", "delete"}}},
		{Name: "hand_res", Schema: &ResourceSchema{Key: "name", Fields: fields, Declarative: true, Verbs: []string{"apply", "get", "list", "delete"}}},
	}}}
	def.ExpandResourceSchemas()

	gen := &def.Resources[0]
	if got := strings.Join(argNames(actionByName(t, gen, "apply").Args), ","); got != "name,text,expect_revision,expect_absent" {
		t.Errorf("apply args %s", got)
	}
	if got := strings.Join(argNames(actionByName(t, gen, "apply").Response.Fields), ","); got != "name,text,revision" {
		t.Errorf("apply response %s", got)
	}
	if got := strings.Join(argNames(actionByName(t, gen, "get").Response.Fields), ","); got != "name,text,revision" {
		t.Errorf("get response %s", got)
	}
	if got := strings.Join(argNames(actionByName(t, gen, "delete").Args), ","); got != "name,expect_revision" {
		t.Errorf("delete args %s", got)
	}
	if len(gen.Schema.Fields) != 2 {
		t.Errorf("the declared schema was mutated: %v", argNames(gen.Schema.Fields))
	}

	hand := &def.Resources[1]
	if got := strings.Join(argNames(actionByName(t, hand, "apply").Args), ","); got != "name,text" {
		t.Errorf("hand-written store's apply args %s", got)
	}
	if got := strings.Join(argNames(actionByName(t, hand, "get").Response.Fields), ","); got != "name,text" {
		t.Errorf("hand-written store's object %s", got)
	}
}

func TestRevisionFieldNameIsReserved(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("a declared field named revision was accepted")
		}
	}()
	s := &ResourceSchema{Key: "name", Declarative: true, GeneratedStore: true, Verbs: []string{"apply", "get"},
		Fields: []ActionArg{{Name: "name", Type: "string"}, {Name: "revision", Type: "string"}}}
	synthesizeCRUD("x", s)
}

// The committed service/*/store_gen.go are what the generator emits from
// access/defs/resource.yaml (a stale one means ./generate.sh was not re-run).
func TestCommittedStoresMatchGenerator(t *testing.T) {
	root := filepath.Join("..", "..")
	data, err := os.ReadFile(filepath.Join(root, "access", "defs", "resource.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var rf ResourceFile
	if err := yaml.Unmarshal(data, &rf); err != nil {
		t.Fatal(err)
	}
	def := &Definition{ResourceFile: rf}
	def.ExpandResourceSchemas()
	files := GenerateStore(&Input{Definition: def})
	if len(files) == 0 {
		t.Fatal("no generated stores")
	}
	for _, f := range files {
		want, err := format.Source([]byte(f.Content))
		if err != nil {
			t.Fatalf("gofmt %s: %v", f.Path, err)
		}
		got, err := os.ReadFile(filepath.Join(root, f.Path))
		if err != nil {
			t.Errorf("%s: %v", f.Path, err)
			continue
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s differs from the generator's output: run ./generate.sh", f.Path)
		}
	}
}

// A generated store with a sensitive field keeps the stored value when apply leaves
// it empty (a `--dump` carries it blank), except over a change of a field it is bound to.
// A sensitive field a dump cannot carry blank (not a string, or with a default), one that
// could not be cleared (no delete) or with a bad bound_to stops generation.
// service/routerconfig has the test of the behaviour.
func TestStoreKeepsEmptySensitiveField(t *testing.T) {
	verbs := []string{"apply", "list", "delete"}
	gen := func(f ActionArg) string {
		f.Name, f.Sensitive = "key", true
		def := &Definition{ResourceFile: ResourceFile{Resources: []ResourceTemplate{
			{Name: "cred", Schema: &ResourceSchema{Key: "name", Declarative: true, GeneratedStore: true, Verbs: verbs, SecretStatusAfter: "revision",
				Fields: []ActionArg{{Name: "name", Type: "string"}, {Name: "host", Type: "string"}, {Name: "seen", Type: "string", ReadOnly: true}, f}}},
		}}}
		def.ExpandResourceSchemas()
		// whitespace-normalized, so the test does not depend on the indentation
		return strings.Join(strings.Fields(GenerateStore(&Input{Definition: def})[0].Content), " ")
	}
	if src := gen(ActionArg{Type: "string"}); !strings.Contains(src, `if prev != nil { if obj.Key == "" { obj.Key = prev.Key } }`) {
		t.Errorf("string sensitive field not kept:\n%s", src)
	}
	if src := gen(ActionArg{Type: "string", BoundTo: []string{"host"}}); !strings.Contains(src, `if prev.Key != "" && obj.Host != prev.Host {`) {
		t.Errorf("bound_to not checked:\n%s", src)
	}
	def := "x"
	for _, tc := range []struct {
		f    ActionArg
		want string
	}{
		{ActionArg{Type: "[]byte"}, "supports only string"},
		{ActionArg{Type: "uint32"}, "supports only string"},
		{ActionArg{Type: "string", Default: &def}, "has a default"},
		{ActionArg{Type: "string", BoundTo: []string{"nope"}}, "bound_to"},
		{ActionArg{Type: "string", BoundTo: []string{"key"}}, "bound_to"},
		{ActionArg{Type: "string", BoundTo: []string{"name"}}, "bound_to"},
		{ActionArg{Type: "string", BoundTo: []string{"seen"}}, "bound_to"},
	} {
		func() {
			defer func() {
				r := recover()
				if err, _ := r.(error); err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Errorf("%+v: recovered %v, want a panic mentioning %q", tc.f, r, tc.want)
				}
			}()
			gen(tc.f)
		}()
	}
	verbs = []string{"apply", "list"}
	defer func() {
		if err, _ := recover().(error); err == nil || !strings.Contains(err.Error(), "no delete") {
			t.Errorf("without a delete: recovered %v", err)
		}
	}()
	gen(ActionArg{Type: "string"})
}

// bound_to where nothing reads it would look like a protection that is not there.
func TestBoundToIsNotIgnored(t *testing.T) {
	bound := ActionArg{Name: "key", Type: "string", Sensitive: true, BoundTo: []string{"host"}}
	plain := bound
	plain.Sensitive = false
	schema := func(generated bool, f ActionArg) *ResourceSchema {
		return &ResourceSchema{Key: "name", Declarative: true, GeneratedStore: generated, Verbs: []string{"apply", "delete"}, SecretStatusAfter: "revision",
			Fields: []ActionArg{{Name: "name", Type: "string"}, {Name: "host", Type: "string"}, f}}
	}
	for name, tc := range map[string]struct {
		r    ResourceTemplate
		stop bool
	}{
		"generated store":     {ResourceTemplate{Name: "cred", Schema: schema(true, bound)}, false},
		"hand-written store":  {ResourceTemplate{Name: "cred", Schema: schema(false, bound)}, true},
		"not sensitive":       {ResourceTemplate{Name: "cred", Schema: schema(true, plain)}, true},
		"arg of an action":    {ResourceTemplate{Name: "cred", Actions: []Action{{Name: "send", Args: []ActionArg{bound}}}}, true},
		"field of a response": {ResourceTemplate{Name: "cred", Actions: []Action{{Name: "send", Response: &ActionResponse{Fields: []ActionArg{bound}}}}}, true},
	} {
		func() {
			defer func() {
				err, _ := recover().(error)
				if stopped := err != nil && strings.Contains(err.Error(), "bound_to"); stopped != tc.stop {
					t.Errorf("%s: %v, want stopped %v", name, err, tc.stop)
				}
			}()
			(&Definition{ResourceFile: ResourceFile{Resources: []ResourceTemplate{tc.r}}}).ExpandResourceSchemas()
		}()
	}
}

// schema.delivery adds pushed_to and pending_on after apply's object fields
// (get keeps the object alone), and the store fills them through its Delivery
// hook. It needs a reconciled generated store.
func TestDeliveryFields(t *testing.T) {
	schema := func() *ResourceSchema {
		return &ResourceSchema{Key: "name", Declarative: true, GeneratedStore: true, Delivery: true, DeliveryAfter: "revision",
			Verbs: []string{"apply", "get", "list"}, Reconcile: &ReconcileSpec{Custom: true, DpType: "workload"},
			Fields:        []ActionArg{{Name: "name", Type: "string"}, {Name: "node", Type: "string"}, {Name: "later", Type: "string"}},
			RevisionAfter: "node"}
	}
	def := &Definition{ResourceFile: ResourceFile{Resources: []ResourceTemplate{{Name: "thing", Schema: schema()}}}}
	def.ExpandResourceSchemas()
	r := &def.Resources[0]
	// A field declared after delivery_after is numbered after the delivery fields.
	if got, want := strings.Join(argNames(actionByName(t, r, "apply").Response.Fields), ","), "name,node,revision,pushed_to,pending_on,later"; got != want {
		t.Errorf("apply response %s, want %s", got, want)
	}
	if got, want := strings.Join(argNames(actionByName(t, r, "get").Response.Fields), ","), "name,node,revision,later"; got != want {
		t.Errorf("get response %s, want %s", got, want)
	}
	if got, want := strings.Join(argNames(actionByName(t, r, "apply").Args), ","), "name,node,expect_revision,expect_absent,later"; got != want {
		t.Errorf("apply args %s, want %s", got, want)
	}
	src := strings.Join(strings.Fields(GenerateStore(&Input{Definition: def})[0].Content), " ")
	if !strings.Contains(src, "if h.Delivery != nil { resp.PushedTo, resp.PendingOn = h.Delivery(gen, prev, obj) }") {
		t.Errorf("Apply does not fill the delivery fields:\n%s", src)
	}

	for name, s := range map[string]*ResourceSchema{
		"not reconciled":             func() *ResourceSchema { s := schema(); s.Reconcile = nil; return s }(),
		"delivery_after not a field": func() *ResourceSchema { s := schema(); s.DeliveryAfter = "missing"; return s }(),
		"no delivery_after":          func() *ResourceSchema { s := schema(); s.DeliveryAfter = ""; return s }(),
		"reserved field": func() *ResourceSchema {
			s := schema()
			s.Fields = append(s.Fields, ActionArg{Name: "pending_on", Type: "[]string"})
			return s
		}(),
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: accepted", name)
				}
			}()
			synthesizeCRUD("thing", s)
		}()
	}
}

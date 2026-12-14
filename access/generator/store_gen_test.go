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

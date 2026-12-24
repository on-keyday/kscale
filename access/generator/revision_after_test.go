package generator

import (
	"strings"
	"testing"
)

// revision_after puts the synthesized revision fields after the named field,
// so a field declared later is numbered after them; without it they go last.
func TestRevisionAfter(t *testing.T) {
	s := &ResourceSchema{
		Key: "name", Declarative: true, GeneratedStore: true, RevisionAfter: "old",
		Fields: []ActionArg{{Name: "name", Type: "string"}, {Name: "old", Type: "string"}, {Name: "new", Type: "string"}},
	}
	apply := buildVerb("thing", s, "apply")
	if got, want := strings.Join(argNames(apply.Args), ","), "name,old,expect_revision,expect_absent,new"; got != want {
		t.Errorf("apply args %s, want %s", got, want)
	}
	if got, want := strings.Join(argNames(apply.Response.Fields), ","), "name,old,revision,new"; got != want {
		t.Errorf("object %s, want %s", got, want)
	}
	if got, want := strings.Join(argNames(buildVerb("thing", s, "delete").Args), ","), "name,expect_revision"; got != want {
		t.Errorf("delete args %s, want %s", got, want)
	}

	// The named field may be a readonly one, which apply does not take.
	s.Fields[1].ReadOnly = true
	if got, want := strings.Join(argNames(buildVerb("thing", s, "apply").Args), ","), "name,expect_revision,expect_absent,new"; got != want {
		t.Errorf("apply args after a readonly field %s, want %s", got, want)
	}
	s.Fields[1].ReadOnly = false

	s.RevisionAfter = ""
	if got, want := strings.Join(argNames(buildVerb("thing", s, "apply").Response.Fields), ","), "name,old,new,revision"; got != want {
		t.Errorf("object without revision_after %s, want %s", got, want)
	}

	s.RevisionAfter = "missing"
	defer func() {
		if recover() == nil {
			t.Error("a revision_after naming no field did not panic")
		}
	}()
	objectFields(s)
}

// Every arg named expect_* is a precondition: the action gets a second RPC, which an
// older control plane refuses. Another action gets none.
func TestConditionalRPC(t *testing.T) {
	r := ResourceTemplate{Name: "thing", Actions: []Action{
		{Name: "put", Args: []ActionArg{{Name: "name", Type: "string"}, {Name: "expect_digest", Type: "string"}, {Name: "expect_absent", Type: "bool"}}, Response: &ActionResponse{}},
		{Name: "get", Args: []ActionArg{{Name: "name", Type: "string"}}, Response: &ActionResponse{}},
	}, RpcService: true}
	if got, want := r.Actions[0].conditionExpr("req"), `req.ExpectDigest != "" || req.ExpectAbsent`; got != want {
		t.Errorf("condition %s, want %s", got, want)
	}
	var b strings.Builder
	emitProtoService(&Writer{W: &b}, &r)
	if got := b.String(); !strings.Contains(got, "rpc PutIf(ksdk.access.ResourceThingActionPutArgsDTO)") || strings.Contains(got, "GetIf") {
		t.Errorf("service:\n%s", got)
	}

	r.Actions[0].Args = []ActionArg{{Name: "expect_tags", Type: "[]string"}}
	defer func() {
		if recover() == nil {
			t.Error("a precondition of a type without a condition did not panic")
		}
	}()
	r.Actions[0].conditionExpr("req")
}

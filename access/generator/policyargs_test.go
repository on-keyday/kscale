package generator

import (
	"strings"
	"testing"
)

func loadRealDefinition(t *testing.T) *Definition {
	t.Helper()
	d, err := LoadDefinition("../defs/resource.yaml", "../defs/policy")
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// argOf returns the declared arg of resource r's action a (after CRUD synthesis).
func argOf(t *testing.T, d *Definition, r, a, arg string) *ActionArg {
	t.Helper()
	for i := range d.Resources {
		if d.Resources[i].Name != r {
			continue
		}
		act := findAction(&d.Resources[i], a)
		if act == nil {
			break
		}
		for j := range act.Args {
			if act.Args[j].Name == arg {
				return &act.Args[j]
			}
		}
	}
	t.Fatalf("no arg %s.%s.%s", r, a, arg)
	return nil
}

// The shipped policies pass: every textual arg they read through a generated
// gate says how its policy view matches what the business acts on.
func TestPolicyArgsOfShippedPolicies(t *testing.T) {
	if err := CheckPolicyArgs(loadRealDefinition(t)); err != nil {
		t.Fatal(err)
	}
}

// Dropping the canonicalization from any arg a shipped policy reads fails the
// check (the open_port "tcp:022" hole came from exactly such an arg).
func TestPolicyArgsWithoutCanonicalForm(t *testing.T) {
	for _, c := range []struct{ resource, action, arg string }{
		{"open_port", "apply", "ports"},
		{"net_service", "apply", "ports"},
		{"user_hierarchy_authority", "create", "authority_name"},
		{"user_hierarchy_authority", "apply", "authority_name"},
		{"agent_memory", "apply", "name"},
		{"agent_memory", "delete", "name"},
		{"bootstrap_token", "issue", "domain"},
		{"bootstrap_token", "issue", "appName"},
	} {
		d := loadRealDefinition(t)
		arg := argOf(t, d, c.resource, c.action, c.arg)
		if arg.PolicyValue == "" && arg.PolicyVerbatim == "" {
			t.Errorf("%s.%s.%s: neither policy_value nor policy_verbatim is set", c.resource, c.action, c.arg)
			continue
		}
		arg.PolicyValue, arg.PolicyVerbatim = "", ""
		err := CheckPolicyArgs(d)
		if err == nil || !strings.Contains(err.Error(), "$env.args."+c.arg+" of "+c.resource+" "+c.action+":") {
			t.Errorf("%s.%s.%s without policy_value/policy_verbatim: err = %v", c.resource, c.action, c.arg, err)
		}
	}
}

func TestCheckPolicyArgs(t *testing.T) {
	cond := func(s string) *Policy { return &Policy{Name: "c", Condition: &s} }
	def := func(args []ActionArg, rpc bool, condition string) *Definition {
		return &Definition{
			ResourceFile: ResourceFile{Resources: []ResourceTemplate{{
				Name: "thing", Kind: "resource", RpcService: rpc,
				Actions: []Action{{Name: "apply", Args: args}},
			}}},
			Policies: []Policy{{Name: "p", Policy: "Deny", Resource: "thing", Action: []string{"apply"},
				Or: &[]*Policy{cond("$resource.name == `thing`"), cond(condition)}}},
		}
	}
	for _, c := range []struct {
		name      string
		args      []ActionArg
		rpc       bool
		condition string
		wantErr   string
	}{
		{"bare string", []ActionArg{{Name: "n", Type: "string"}}, true, "$env.args.n prefix `x/`", "needs policy_value"},
		{"bare list", []ActionArg{{Name: "n", Type: "[]string"}}, true, "$env.args.n list_contains `x`", "needs policy_value"},
		{"policy_value", []ActionArg{{Name: "n", Type: "string", PolicyValue: "pkg.F"}}, true, "$env.args.n prefix `x/`", ""},
		{"policy_verbatim", []ActionArg{{Name: "n", Type: "string", PolicyVerbatim: "map key"}}, true, "$env.args.n prefix `x/`", ""},
		{"both", []ActionArg{{Name: "n", Type: "string", PolicyValue: "pkg.F", PolicyVerbatim: "map key"}}, true, "$env.args.n prefix `x/`", "not both"},
		{"parsed type", []ActionArg{{Name: "d", Type: "time.Duration"}}, true, "$env.args.d duration_lte `5m`", ""},
		{"no gate", []ActionArg{{Name: "n", Type: "string"}}, false, "$env.args.n suffix `.o`", ""},
		{"undeclared", []ActionArg{{Name: "n", Type: "string", PolicyVerbatim: "x"}}, true, "$env.args.m == `x`", "no such arg"},
		{"sensitive", []ActionArg{{Name: "n", Type: "string", Sensitive: true}}, true, "$env.args.n == `x`", "sensitive"},
		{"not attributable", []ActionArg{{Name: "n", Type: "bool"}}, true, "$env.args.n == `x`", "never reaches policies"},
		{"no args read", []ActionArg{{Name: "n", Type: "string"}}, true, "$user.roles list_contains `admin`", ""},
	} {
		err := CheckPolicyArgs(def(c.args, c.rpc, c.condition))
		switch {
		case c.wantErr == "" && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)):
			t.Errorf("%s: err = %v, want %q", c.name, err, c.wantErr)
		}
	}

	d := def([]ActionArg{{Name: "n", Type: "string", PolicyVerbatim: "x"}}, true, "$env.args.n == `x`")
	d.Policies[0].Action = []string{"apply", "nope"}
	if err := CheckPolicyArgs(d); err == nil || !strings.Contains(err.Error(), `no action "nope"`) {
		t.Errorf("policy on an undeclared action: err = %v", err)
	}
}

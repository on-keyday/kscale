package generator

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"

	"github.com/goccy/go-yaml"
)

// LoadDefinition reads the resource declarations and every policy file under
// policyDir, and synthesizes the CRUD actions of the resource schemas.
func LoadDefinition(resourceFile, policyDir string) (*Definition, error) {
	data, err := os.ReadFile(resourceFile)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", resourceFile, err)
	}
	var rf ResourceFile
	if err := yaml.Unmarshal(data, &rf); err != nil {
		return nil, fmt.Errorf("unmarshal %s: %w", resourceFile, err)
	}
	def := &Definition{ResourceFile: rf}
	err = fs.WalkDir(os.DirFS(policyDir), ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		fileData, err := os.ReadFile(filepath.Join(policyDir, path))
		if err != nil {
			return err
		}
		var p Policy
		if err := yaml.Unmarshal(fileData, &p); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		def.Policies = append(def.Policies, p)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk policy dir %s: %w", policyDir, err)
	}
	def.ExpandResourceSchemas()
	return def, nil
}

var envArgsRef = regexp.MustCompile(`\$env\.args\.([A-Za-z0-9_]+)`)

// policyArgRefs collects the names of the $env.args a policy tree reads.
func policyArgRefs(p *Policy, out map[string]bool) {
	if p == nil {
		return
	}
	if p.Condition != nil {
		for _, m := range envArgsRef.FindAllStringSubmatch(*p.Condition, -1) {
			out[m[1]] = true
		}
	}
	for _, subs := range []*[]*Policy{p.And, p.Or, p.Xor} {
		if subs == nil {
			continue
		}
		for _, sub := range *subs {
			policyArgRefs(sub, out)
		}
	}
	policyArgRefs(p.Not, out)
}

// textualArgType reports whether an arg reaches policies as text the caller
// spelled. Such a value can be written several ways that the business reads as
// one (case, leading zeros, a trailing dot, ...), so a policy comparing it as
// text can judge another value than the one acted on (CWE-180, validate before
// canonicalize). Numbers, durations, times and addresses are parsed into the
// request DTO once and both sides read that one value.
func textualArgType(t string) bool {
	switch t {
	case "string", "[]string", "objproto.ConnectionID", "*objproto.ConnectionID":
		return true
	}
	return false
}

// CheckPolicyArgs checks every $env.args.<name> that a policy reads against the
// actions the policy names:
//   - the arg must be declared on each action, and reach the policy (not
//     sensitive, of an attributable type); otherwise the policy always sees it
//     missing;
//   - on an action a generated gate authorizes, a textual arg must carry either
//     policy_value (the gate shows policies the canonical value the func
//     returns) or policy_verbatim (why the business acts on the exact string the
//     policy saw), not both. This makes whoever adds a policy on a new arg decide
//     how the policy's view and the business's view are kept the same.
//
// Actions no generated gate authorizes are not checked for the second rule: the
// generated gate is what applies policy_value. (A hand-written authorizer, such
// as the remote_shell one in cmd/controlplane, has to canonicalize by itself.)
func CheckPolicyArgs(d *Definition) error {
	resources := map[string]*ResourceTemplate{}
	for i := range d.Resources {
		resources[d.Resources[i].Name] = &d.Resources[i]
	}
	var errs []string
	for i := range d.Policies {
		p := &d.Policies[i]
		refs := map[string]bool{}
		policyArgRefs(p, refs)
		if len(refs) == 0 {
			continue
		}
		names := make([]string, 0, len(refs))
		for n := range refs {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, rn := range p.ResourceNames() {
			r, ok := resources[rn]
			if !ok {
				errs = append(errs, fmt.Sprintf("policy %q: resource %q is not declared", p.Name, rn))
				continue
			}
			gated := map[string]bool{}
			if r.generatesGate() {
				for _, a := range r.rpcActions() {
					gated[a.Name] = true
				}
			}
			for _, an := range p.Action {
				a := findAction(r, an)
				if a == nil {
					errs = append(errs, fmt.Sprintf("policy %q: resource %q has no action %q", p.Name, rn, an))
					continue
				}
				for _, n := range names {
					if msg := checkPolicyArg(a, n, gated[an]); msg != "" {
						errs = append(errs, fmt.Sprintf("policy %q reads $env.args.%s of %s %s: %s", p.Name, n, rn, an, msg))
					}
				}
			}
		}
	}
	if len(errs) > 0 {
		sort.Strings(errs)
		msg := "policy args:"
		for _, e := range errs {
			msg += "\n  " + e
		}
		return fmt.Errorf("%s", msg)
	}
	return nil
}

func findAction(r *ResourceTemplate, name string) *Action {
	for i := range r.Actions {
		if r.Actions[i].Name == name {
			return &r.Actions[i]
		}
	}
	return nil
}

func checkPolicyArg(a *Action, name string, gated bool) string {
	var arg *ActionArg
	for i := range a.Args {
		if a.Args[i].Name == name {
			arg = &a.Args[i]
		}
	}
	switch {
	case arg == nil:
		return "no such arg"
	case arg.Sensitive:
		return "the arg is sensitive, so the gate never shows it to policies"
	case !isAttributable(arg.Type):
		return fmt.Sprintf("type %s never reaches policies", arg.Type)
	case arg.PolicyValue != "" && arg.PolicyVerbatim != "":
		return "set policy_value or policy_verbatim, not both"
	case !gated || !textualArgType(arg.Type):
		return ""
	case arg.PolicyValue == "" && arg.PolicyVerbatim == "":
		return "a textual arg a policy reads needs policy_value (a func giving the canonical value the business acts on) " +
			"or policy_verbatim (why the business acts on the exact string the policy judged)"
	}
	return ""
}

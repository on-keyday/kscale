package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/on-keyday/kscale/desiredstate"
	"github.com/on-keyday/kscale/protobuf/wire"
)

// applySetResource is the command_name of the inventory resource: one entry per
// named set, members = "<resource>/<key>" of what the set's last apply put on the CP.
const applySetResource = "apply-set"

// Plan ops, in the order Plan.String prints them.
const (
	PlanCreate    = "create"    // the document has it, the CP does not
	PlanUpdate    = "update"    // both have it and some compared field differs
	PlanUnchanged = "unchanged" // both have it and every compared field is equal: not re-applied
	PlanDelete    = "delete"    // a member of the set the document no longer has
	PlanForget    = "forget"    // such a member that cannot be deleted: it only leaves the set
	PlanKeep      = "keep"      // such a member this client cannot judge: it stays in the set
)

// PlanItem is one resource a set apply would touch.
type PlanItem struct {
	Op       string
	Resource string // command_name
	Key      string // the value of the resource's key field
	// Fields: for update, the apply args that differ; for any op on an entry that
	// exists, Unknown lists the sensitive args the document sets (list blanks them,
	// so the plan cannot tell whether they change).
	Fields  []string
	Unknown []string
	// Revision is the object revision the plan read (0 if the resource has none):
	// a prune deletes with it as expect_revision, so an object re-applied since the
	// plan is not deleted.
	Revision uint64
	// Joins: the entry is on the CP but not yet a member of the set (it was made
	// outside the set); the apply adopts it.
	Joins bool
	Note  string
	args  map[string]string // the document's apply args (create/update/unchanged)
}

// Member is the inventory spelling of the item.
func (it PlanItem) Member() string { return it.Resource + "/" + it.Key }

// Plan is what applying a document as a set would change on the CP.
type Plan struct {
	Set string // "" = no set: nothing is deleted and no inventory is kept
	// SetRevision is the inventory entry's revision the plan read, 0 when the set
	// is new; the apply writes the inventory with it as its precondition.
	SetRevision uint64
	Members     []string // the set's members as the plan read them
	Items       []PlanItem
}

// NewMembers is the inventory after a complete apply: the document's entries.
func (p *Plan) NewMembers() []string {
	var out []string
	for _, it := range p.Items {
		if it.args != nil {
			out = append(out, it.Member())
		}
	}
	sort.Strings(out)
	return out
}

// String renders the plan, one line per item, then a count per op.
func (p *Plan) String() string {
	var b strings.Builder
	if p.Set == "" {
		b.WriteString("plan (no set: nothing is deleted):\n")
	} else if p.SetRevision == 0 {
		fmt.Fprintf(&b, "plan for set %q (new set):\n", p.Set)
	} else {
		fmt.Fprintf(&b, "plan for set %q (inventory revision %d, %d members):\n", p.Set, p.SetRevision, len(p.Members))
	}
	sign := map[string]string{PlanCreate: "+", PlanUpdate: "~", PlanUnchanged: "=", PlanDelete: "-", PlanForget: "!", PlanKeep: "?"}
	count := map[string]int{}
	for _, it := range p.Items {
		count[it.Op]++
		fmt.Fprintf(&b, "  %s %s", sign[it.Op], it.Member())
		var notes []string
		if len(it.Fields) > 0 {
			notes = append(notes, "changes: "+strings.Join(it.Fields, ", "))
		}
		if len(it.Unknown) > 0 {
			notes = append(notes, "not compared (sensitive): "+strings.Join(it.Unknown, ", "))
		}
		if it.Joins {
			notes = append(notes, "joins the set")
		}
		if it.Note != "" {
			notes = append(notes, it.Note)
		}
		if len(notes) > 0 {
			b.WriteString("  (" + strings.Join(notes, "; ") + ")")
		}
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "%d to create, %d to update, %d to delete, %d unchanged",
		count[PlanCreate], count[PlanUpdate], count[PlanDelete], count[PlanUnchanged])
	if count[PlanForget] > 0 {
		fmt.Fprintf(&b, ", %d leave the set without a delete", count[PlanForget])
	}
	if count[PlanKeep] > 0 {
		fmt.Fprintf(&b, ", %d kept in the set unjudged", count[PlanKeep])
	}
	b.WriteString("\n")
	return b.String()
}

// PlanConfig compares a yaml-apply document with the CP's declared state and
// returns what applying it would change, without changing anything. With set
// non-empty the document is that named set: members of the set (its inventory,
// the apply-set resource) that the document no longer holds are planned for
// deletion. Nothing outside the set is ever planned for deletion: a resource
// another writer made, or another set's member, is not in this set's inventory.
// A document entry that is another set's member is refused (two sets would undo
// each other's applies). Every document entry must name its resource's key.
func PlanConfig(ctx context.Context, src *wire.StreamSource, set string, data []byte) (*Plan, error) {
	entries, err := ParseApplyEntries(data)
	if err != nil {
		return nil, err
	}
	if set != "" && len(entries) == 0 {
		// An empty file (a wrong path, a truncated write) would otherwise delete
		// every member of the set.
		return nil, fmt.Errorf("the document has no entries: refusing to plan set %q down to nothing", set)
	}
	p := &Plan{Set: set}

	// The set's inventory, and every other set's, to refuse a shared member.
	owner := map[string]string{} // member -> another set holding it
	inSet := map[string]bool{}
	if set != "" {
		sets, err := listItems(ctx, src, applySetResource)
		if err != nil {
			return nil, fmt.Errorf("read the set inventories: %w", err)
		}
		for _, s := range sets {
			name, _ := s["name"].(string)
			var members []string
			if raw, ok := s["members"].([]any); ok {
				for _, m := range raw {
					if ms, ok := m.(string); ok {
						members = append(members, ms)
					}
				}
			}
			if name == set {
				p.SetRevision = itemRevision(s)
				p.Members = members
				for _, m := range members {
					inSet[m] = true
				}
				continue
			}
			for _, m := range members {
				owner[m] = name
			}
		}
	}

	c := newObjectCache(ctx, src)
	seen := map[string]int{}
	for i, e := range entries {
		if set != "" && e.Resource == applySetResource {
			return nil, fmt.Errorf("entry %d: an %s cannot be a member of a set", i, applySetResource)
		}
		spec, _ := SpecFor(e.Resource)
		if spec.Key == "" {
			return nil, fmt.Errorf("entry %d (%s): the resource has no key field to plan by", i, e.Resource)
		}
		raw, ok := e.Args[spec.Key]
		if !ok {
			return nil, fmt.Errorf("entry %d (%s): missing its key %q", i, e.Resource, spec.Key)
		}
		key, err := canonScalar(keyArg(spec).Type, raw)
		if err != nil {
			return nil, fmt.Errorf("entry %d (%s): key %s: %w", i, e.Resource, spec.Key, err)
		}
		// The CP may store the key in another spelling (a bare address as its
		// /32, a node selector as the node's name): plan by the stored one.
		key, obj, exists, err := c.find(e.Resource, key)
		if err != nil {
			return nil, err
		}
		m := e.Resource + "/" + key
		if j, dup := seen[m]; dup {
			return nil, fmt.Errorf("entry %d: %s is also entry %d", i, m, j)
		}
		seen[m] = i
		if s, ok := owner[m]; ok {
			return nil, fmt.Errorf("%s is a member of set %q: release it there first (rewrite %q's members without it with `--resource %s --op apply`, which leaves the object as it is; or apply %q without it, which deletes the object)", m, s, s, applySetResource, s)
		}
		it := PlanItem{Resource: e.Resource, Key: key, args: e.Args}
		if !exists {
			it.Op = PlanCreate
		} else {
			it.Revision = itemRevision(obj)
			it.Joins = set != "" && !inSet[m]
			changed, unknown, err := compareEntry(spec, e.Args, obj)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", m, err)
			}
			if e.Resource == expectedNodeResource && obj["declared"] != true {
				// node start or drain made the entry: only an apply declares the node.
				changed = append(changed, "declared")
			}
			it.Fields, it.Unknown = changed, unknown
			it.Op = PlanUnchanged
			if len(changed) > 0 {
				it.Op = PlanUpdate
			}
		}
		p.Items = append(p.Items, it)
	}

	// Members the document dropped, deleted in the reverse of the resources'
	// declaration order (resource.yaml declares a referenced resource before the
	// one referring to it: a container goes before the workload_secret it reads).
	var gone []PlanItem
	for _, m := range p.Members {
		if _, kept := seen[m]; kept {
			continue
		}
		res, key, _ := strings.Cut(m, "/")
		it := PlanItem{Resource: res, Key: key}
		spec, known := SpecFor(res)
		_, canDelete := ActionSpecFor(res, "delete")
		switch {
		case !known || spec.Key == "":
			// A newer client's member: keep it, so the set still owns it.
			it.Op, it.Note = PlanKeep, "resource unknown to this client: kept in the set"
		case res == applySetResource:
			it.Op, it.Note = PlanForget, "an inventory is never pruned"
		case !canDelete:
			it.Op, it.Note = PlanForget, "the resource has no delete: it stays on the CP"
		default:
			ck, obj, exists, err := c.find(res, key)
			if err != nil {
				return nil, err
			}
			if !exists {
				it.Op, it.Note = PlanForget, "already gone from the CP"
			} else if _, kept := seen[res+"/"+ck]; kept {
				// The member was recorded in another spelling of an entry the
				// document still has.
				it.Op, it.Note = PlanForget, "recorded as "+res+"/"+ck
			} else {
				it.Op, it.Revision = PlanDelete, itemRevision(obj)
				it.Key = ck
				switch res {
				case expectedNodeResource:
					it.Note = "the node's certificate stays valid; `expected-node --op retire` revokes it"
				case imagePolicyResource:
					// Not the last one, as planned: the document has another, or is refused below.
					it.Note = "container apply then refuses the images that only it allows; the policies in the document stay in force"
				default:
					if len(spec.Sensitive) > 0 {
						it.Note = "the control plane forgets its " + strings.Join(spec.Sensitive, ", ") + " too"
					}
				}
			}
		}
		gone = append(gone, it)
	}
	// The same for the node inventory: a --dump whose list of it failed has only a
	// comment there. Without any declaration, nothing tells a retired node, or a
	// mistyped name, from a node in service.
	// And for the image policies: without any, every image is allowed.
	for _, g := range []struct{ res, what string }{
		{expectedNodeResource, "every node declaration of set %q"},
		{imagePolicyResource, "every image policy of set %q, as containers may be declared with every image once no policy is left"},
	} {
		inDocument := func(it PlanItem) bool { return it.args != nil && it.Resource == g.res }
		dropped := func(it PlanItem) bool { return it.Op == PlanDelete && it.Resource == g.res }
		if slices.ContainsFunc(gone, dropped) && !slices.ContainsFunc(p.Items, inDocument) {
			return nil, fmt.Errorf("the document has no %s entry left: refusing to delete "+g.what+" (if that is meant, delete them with `--resource %s --op delete` first)", g.res, set, g.res)
		}
	}
	order := map[string]int{}
	for i, r := range ResourceSpecs {
		order[r.Command] = i
	}
	sort.SliceStable(gone, func(i, j int) bool {
		if order[gone[i].Resource] != order[gone[j].Resource] {
			return order[gone[i].Resource] > order[gone[j].Resource]
		}
		return gone[i].Key < gone[j].Key
	})
	p.Items = append(p.Items, gone...)
	return p, nil
}

// objectCache holds the CP's declared objects of each resource a plan touches,
// by the key the CP stores them under.
type objectCache struct {
	ctx     context.Context
	src     *wire.StreamSource
	objects map[string]map[string]map[string]any // resource -> key -> list item
}

func newObjectCache(ctx context.Context, src *wire.StreamSource) *objectCache {
	return &objectCache{ctx: ctx, src: src, objects: map[string]map[string]map[string]any{}}
}

// find looks up one object by key. A key the list does not hold is asked of
// get, which takes every spelling the resource accepts (the services that
// rewrite a key on apply look it up the same way): the stored key comes back.
func (c *objectCache) find(res, key string) (string, map[string]any, bool, error) {
	spec, _ := SpecFor(res)
	byKey, done := c.objects[res]
	if !done {
		items, err := listItems(c.ctx, c.src, res)
		if err != nil {
			return "", nil, false, fmt.Errorf("list %s: %w", res, err)
		}
		byKey = map[string]map[string]any{}
		for _, it := range items {
			k, err := itemScalar(keyArg(spec).Type, it[spec.Key])
			if err != nil {
				return "", nil, false, fmt.Errorf("list %s: key: %w", res, err)
			}
			byKey[k] = it
		}
		c.objects[res] = byKey
	}
	if obj, ok := byKey[key]; ok {
		return key, obj, true, nil
	}
	ck, ok := storedKey(c.ctx, c.src, res, key)
	if !ok {
		return key, nil, false, nil
	}
	obj, ok := byKey[ck]
	return ck, obj, ok, nil
}

// storedKey asks get for the key the CP stores an object under (false: get
// does not find it, or the resource has no get).
func storedKey(ctx context.Context, src *wire.StreamSource, res, key string) (string, bool) {
	spec, _ := SpecFor(res)
	if !hasArg(res, "get", spec.Key) {
		return "", false
	}
	out, err := DispatchResource(ctx, src, res, "get", map[string]string{spec.Key: key})
	if err != nil {
		return "", false
	}
	var obj map[string]any
	if err := decodeJSON(out, &obj); err != nil {
		return "", false
	}
	ck, err := itemScalar(keyArg(spec).Type, obj[spec.Key])
	if err != nil || ck == "" {
		return "", false
	}
	return ck, true
}

// SetApplyResult is the outcome of ApplySetConfig: the plan it carried out, the
// per-entry apply and delete outcomes, and the inventory it left.
type SetApplyResult struct {
	Plan    *Plan
	Applied []ApplyResult // the entries applied (an unchanged one is not)
	Deleted []ApplyResult // Resource is "<resource>/<key>"
	Members []string      // the set's inventory after the apply
}

// ApplySetConfig applies a yaml-apply document as the named set: it plans (as
// PlanConfig), records the set's old and new members in the inventory, applies
// the document's entries in order (all but those the plan found unchanged),
// deletes the members the document dropped, and writes the inventory down to
// the document's entries.
//
// The inventory is written before anything is applied, so a run cut short leaves
// no object the set created outside its inventory. Each inventory write is
// conditional on the revision read before it: an apply whose plan read an
// inventory another apply of the set has since written changes nothing. Applies
// of one set that overlap in other ways are not serialized (the later plan sees
// the earlier's first write): run one at a time.
//
// A failed apply stops the run before any delete; the inventory keeps the old
// members and the entries applied so far. An apply that succeeds with Warnings
// does not stop the others, but holds the deletes back, and is an error if there
// are any: what is not in effect yet may be what replaces a member to be deleted.
// That is for the run that applied it. The next one finds the entry unchanged
// and deletes. A failed delete stops the deletes; it
// and the deletes not tried stay members, so the next apply of the set tries
// them again. Each delete is the resource's own delete RPC, gated by its own
// policy, with the revision the plan read where the resource has revisions, so
// an object re-applied after the plan is not deleted.
func ApplySetConfig(ctx context.Context, src *wire.StreamSource, set string, data []byte) (*SetApplyResult, error) {
	if set == "" {
		return nil, fmt.Errorf("ApplySetConfig needs a set name")
	}
	p, err := PlanConfig(ctx, src, set, data)
	if err != nil {
		return nil, err
	}
	r := &SetApplyResult{Plan: p}

	union := sortedUnion(p.Members, p.NewMembers())
	rev, err := writeInventory(ctx, src, set, union, p.SetRevision)
	if err != nil {
		return r, fmt.Errorf("record the set %q before applying: %w", set, err)
	}
	r.Members = union

	var done []string // members of the entries now on the CP as the document has them
	for _, it := range p.Items {
		if it.args == nil {
			continue
		}
		if it.Op == PlanUnchanged && len(it.Unknown) == 0 {
			// Re-applying would bump the revision for nothing.
			done = append(done, it.Member())
			continue
		}
		out, err := DispatchResource(ctx, src, it.Resource, "apply", it.args)
		r.Applied = append(r.Applied, ApplyResult{Resource: it.Resource, Output: out, Err: err})
		m := it.Member()
		if it.Op == PlanCreate {
			// Record the key the CP stored it under.
			if ck, ok := storedKey(ctx, src, it.Resource, it.Key); ok {
				m = it.Resource + "/" + ck
			} else if err != nil {
				m = "" // failed and not stored: not the set's
			}
		}
		if m != "" {
			done = append(done, m)
		}
		if err != nil {
			members := sortedUnion(p.Members, done)
			if _, werr := writeInventory(ctx, src, set, members, rev); werr == nil {
				r.Members = members
			}
			return r, fmt.Errorf("apply %s: %w (nothing deleted)", it.Member(), err)
		}
	}

	kept := done
	var delErr error
	for _, a := range r.Applied {
		if w := a.Warnings(); len(w) > 0 && slices.ContainsFunc(p.Items, func(it PlanItem) bool { return it.Op == PlanDelete }) {
			delErr = fmt.Errorf("everything is applied, but nothing deleted: %s: %s (once it is in effect, apply the set again to delete)", a.Resource, strings.Join(w, "; "))
			break
		}
	}
	for _, it := range p.Items {
		if it.Op == PlanKeep {
			kept = append(kept, it.Member())
		}
		if it.Op != PlanDelete {
			continue
		}
		if delErr != nil {
			kept = append(kept, it.Member())
			continue
		}
		spec, _ := SpecFor(it.Resource)
		args := map[string]string{spec.Key: it.Key}
		var out string
		var err error
		if hasArg(it.Resource, "delete", "expect_revision") {
			args["expect_revision"] = strconv.FormatUint(it.Revision, 10)
			if it.Revision == 0 {
				// Every object of such a resource has one, unless the CP predates them.
				err = desiredstate.ErrNoPreconditions
			}
		}
		if err == nil {
			out, err = DispatchResource(ctx, src, it.Resource, "delete", args)
		}
		r.Deleted = append(r.Deleted, ApplyResult{Resource: it.Member(), Output: out, Err: err})
		if err != nil {
			delErr = fmt.Errorf("delete %s: %w (it and the deletes after it stay in the set)", it.Member(), err)
			kept = append(kept, it.Member())
		}
	}
	kept = sortedUnion(kept)
	if _, err := writeInventory(ctx, src, set, kept, rev); err != nil {
		return r, fmt.Errorf("record the set %q after applying: %w", set, err)
	}
	r.Members = kept
	return r, delErr
}

func sortedUnion(lists ...[]string) []string {
	var out []string
	for _, l := range lists {
		out = append(out, l...)
	}
	sort.Strings(out)
	return slices.Compact(out)
}

// writeInventory stores the set's members on the condition that the inventory is
// still at rev (absent when rev is 0), and returns the new revision.
func writeInventory(ctx context.Context, src *wire.StreamSource, set string, members []string, rev uint64) (uint64, error) {
	if members == nil {
		members = []string{}
	}
	mj, err := json.Marshal(members)
	if err != nil {
		return 0, err
	}
	args := map[string]string{"name": set, "members": string(mj)}
	if rev == 0 {
		args["expect_absent"] = "true"
	} else {
		args["expect_revision"] = strconv.FormatUint(rev, 10)
	}
	out, err := DispatchResource(ctx, src, applySetResource, "apply", args)
	if err != nil {
		return 0, err
	}
	var resp map[string]any
	if err := decodeJSON(out, &resp); err != nil {
		return 0, fmt.Errorf("decode the inventory write: %w", err)
	}
	return itemRevision(resp), nil
}

// compareEntry compares a document entry's apply args with the CP's object. An
// arg the document leaves out is applied as its zero value, so it is compared as
// such. A sensitive arg is blanked by list: an empty one keeps the stored value
// (not a change), a set one cannot be compared and is reported as unknown.
func compareEntry(spec ResourceSpec, args map[string]string, obj map[string]any) (changed, unknown []string, err error) {
	apply, _ := ActionSpecFor(spec.Command, "apply")
	for _, a := range apply.Args {
		if a.Name == "expect_revision" || a.Name == "expect_absent" || a.Name == spec.Key {
			continue // the key matched already, maybe in another spelling
		}
		v := args[a.Name]
		if slices.Contains(spec.Sensitive, a.Name) {
			if v != "" {
				unknown = append(unknown, a.Name)
			}
			continue
		}
		eq, err := argEqual(a, v, obj[a.Name])
		if err != nil {
			return nil, nil, fmt.Errorf("arg %s: %w", a.Name, err)
		}
		if !eq {
			changed = append(changed, a.Name)
		}
	}
	return changed, unknown, nil
}

// argEqual compares a document arg (the raw string the dispatch binds) with the
// list item's json value, both read the way the dispatch would bind them.
func argEqual(a ArgSpec, doc string, item any) (bool, error) {
	if scalarArgType(a.Type) {
		d, err := canonScalar(a.Type, doc)
		if err != nil {
			return false, err
		}
		o, err := itemScalar(a.Type, item)
		if err != nil {
			return false, err
		}
		return d == o, nil
	}
	if a.Type == "[]string" {
		l, err := parseStringList(doc)
		if err != nil {
			return false, err
		}
		var d any
		if len(l) > 0 {
			el := make([]any, len(l))
			for i, s := range l {
				el[i] = s
			}
			d = el
		}
		return reflect.DeepEqual(d, emptyToNil(item)), nil
	}
	var d any
	if doc != "" {
		if err := decodeJSON(doc, &d); err != nil {
			return false, fmt.Errorf("not JSON: %w", err)
		}
	}
	return reflect.DeepEqual(emptyToNil(d), emptyToNil(item)), nil
}

// canonScalar is the canonical string of a scalar arg as the dispatch binds it:
// an empty number or bool is its zero, a number loses leading zeros and signs.
func canonScalar(typ, v string) (string, error) {
	switch {
	case typ == "bool":
		if v == "" {
			return "false", nil
		}
		b, err := strconv.ParseBool(v)
		if err != nil {
			return "", err
		}
		return strconv.FormatBool(b), nil
	case strings.HasPrefix(typ, "uint"):
		if v == "" {
			return "0", nil
		}
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			return "", err
		}
		return strconv.FormatUint(n, 10), nil
	case strings.HasPrefix(typ, "int"):
		if v == "" {
			return "0", nil
		}
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return "", err
		}
		return strconv.FormatInt(n, 10), nil
	default:
		return v, nil
	}
}

// itemScalar is canonScalar of a list item's json value (absent = zero: the
// DTOs omit empty fields).
func itemScalar(typ string, v any) (string, error) {
	switch x := v.(type) {
	case nil:
		return canonScalar(typ, "")
	case string:
		return canonScalar(typ, x)
	case json.Number:
		return canonScalar(typ, x.String())
	case bool:
		return canonScalar(typ, strconv.FormatBool(x))
	default:
		return "", fmt.Errorf("unexpected %T for a %s", v, typ)
	}
}

// emptyToNil folds the empty forms the DTOs omit ([] and {}) into nil.
func emptyToNil(v any) any {
	switch x := v.(type) {
	case []any:
		if len(x) == 0 {
			return nil
		}
	case map[string]any:
		if len(x) == 0 {
			return nil
		}
	}
	return v
}

func itemRevision(obj map[string]any) uint64 {
	n, ok := obj["revision"].(json.Number)
	if !ok {
		return 0
	}
	r, _ := strconv.ParseUint(n.String(), 10, 64)
	return r
}

// keyArg is the ArgSpec of a resource's key field (its type), from whichever
// action takes it.
func keyArg(spec ResourceSpec) ArgSpec {
	for _, a := range spec.Actions {
		for _, arg := range a.Args {
			if arg.Name == spec.Key {
				return arg
			}
		}
	}
	return ArgSpec{Name: spec.Key, Type: "string"}
}

func hasArg(resource, action, arg string) bool {
	spec, ok := ActionSpecFor(resource, action)
	if !ok {
		return false
	}
	for _, a := range spec.Args {
		if a.Name == arg {
			return true
		}
	}
	return false
}

func listItems(ctx context.Context, src *wire.StreamSource, resource string) ([]map[string]any, error) {
	out, err := DispatchResource(ctx, src, resource, "list", map[string]string{})
	if err != nil {
		return nil, err
	}
	var resp struct {
		Items []map[string]any `json:"items"`
	}
	if err := decodeJSON(out, &resp); err != nil {
		return nil, err
	}
	return resp.Items, nil
}

// decodeJSON keeps numbers exact (json.Number): revisions and byte counts are
// uint64.
func decodeJSON(s string, v any) error {
	d := json.NewDecoder(bytes.NewReader([]byte(s)))
	d.UseNumber()
	return d.Decode(v)
}

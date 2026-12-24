package client

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/on-keyday/kscale/protobuf/wire"
)

// DumpDesired renders the LIVE desired state of every declarative resource as a
// yaml-apply document — the same shape `cli --apply` consumes, so the dump round-trips.
// It is sourced from each resource's `list`, so write-only / sensitive fields (secret
// values, router passwords, dns api_tokens) are blanked by construction: the dump never
// exposes secrets. Re-applying it to a CP that holds them keeps them: an apply that
// leaves a sensitive field empty keeps the stored value (the generated stores, and
// workload_secret's hand-written one). A CP without them gets none from the dump: an
// entry it does not hold yet is stored with the field empty, which the apply reports as
// "<field>=none" (workload_secret refuses it). The QUIC-LB `secret` has no such field: the CP makes its value when the name is
// first applied and keeps it when it is applied again. The set mirrors ApplyExample (resources with an `apply` action). A
// resource whose list is denied/empty/unlistable is noted as a comment and skipped.
// The output is ordered — resources by dumpOrder, each resource's entries by their
// key — so two dumps of an unchanged CP are byte-identical, whatever order a `list`
// answers in, and can be diffed against each other.
func DumpDesired(ctx context.Context, src *wire.StreamSource) (string, error) {
	var b strings.Builder
	b.WriteString("# kscale desired-state dump (live). Re-appliable with:  cli --apply <file>\n")
	b.WriteString("# Sensitive fields (secret values, passwords, tokens) are blanked by design;\n")
	b.WriteString("# applying one blank keeps the value the CP already stores (a CP that has\n")
	b.WriteString("# none gets none, and the apply says \"=none\": set them again there). If the destination of a secret (a router's\n")
	b.WriteString("# hostname, a BGP peer) is another one there, the blank is refused.\n")
	for _, r := range dumpOrder() {
		applySpec, ok := ActionSpecFor(r.Command, "apply")
		if !ok {
			continue // not declarative (no apply action)
		}
		if r.Command == applySetResource {
			continue // set bookkeeping, written by `--apply --set`, not by a document
		}
		if _, ok := ActionSpecFor(r.Command, "list"); !ok {
			continue // nothing to enumerate
		}
		out, err := DispatchResource(ctx, src, r.Command, "list", map[string]string{})
		if err != nil {
			b.WriteString("\n# " + r.Command + ": list skipped (" + err.Error() + ")\n")
			continue
		}
		var resp struct {
			Items []map[string]any `json:"items"`
		}
		if err := json.Unmarshal([]byte(out), &resp); err != nil {
			b.WriteString("\n# " + r.Command + ": unparseable list (" + err.Error() + ")\n")
			continue
		}
		for _, e := range dumpEntries(r.Command, r.Key, applySpec, resp.Items) {
			b.WriteString("\n" + e.yaml)
		}
	}
	return b.String(), nil
}

// dumpEntry is one entry of a resource's dump block: the value of the resource's key
// field and the rendered yaml-apply entry.
type dumpEntry struct {
	key  string
	yaml string
}

// dumpEntries turns a resource's list items into dump entries, ordered by the
// resource's key. Ordering is what makes a dump reproducible: a store whose list has
// no fixed order (the CA cert map behind `authority list` is Go map iteration) would
// otherwise put the same set of authorities in a different order on every `--dump`, so
// a dump could not be diffed against the last one to check a seed applied idempotently
// or to review what changed between releases. Key order is the order every generated
// store already answers `list` in (sort.Strings on its key), so the dump matches it;
// ties, and a list item that does not carry the key at all, fall back to the rendered
// entry, which makes the dump a canonical rendering of the entry SET whatever order
// any list answers in.
func dumpEntries(command, key string, applySpec ActionSpec, items []map[string]any) []dumpEntry {
	out := make([]dumpEntry, 0, len(items))
	for _, item := range items {
		args := map[string]string{}
		for _, a := range applySpec.Args {
			if v, ok := item[a.Name]; ok {
				args[a.Name] = stringifyArg(a, v)
			}
		}
		out = append(out, dumpEntry{key: args[key], yaml: ApplyEntryYAML(command, args)})
	}
	slices.SortStableFunc(out, func(a, b dumpEntry) int {
		if a.key != b.key {
			return strings.Compare(a.key, b.key)
		}
		return strings.Compare(a.yaml, b.yaml)
	})
	return out
}

// stringifyArg renders a json-decoded list item field as the raw string ApplyEntryYAML
// expects: list / structured args as their JSON encoding (so they re-parse at apply),
// scalars as their plain form (no float exponents, no extra quoting).
func stringifyArg(a ArgSpec, v any) string {
	if v == nil {
		return ""
	}
	if !scalarArgType(a.Type) {
		j, _ := json.Marshal(v)
		return string(j)
	}
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	default:
		return fmt.Sprint(v)
	}
}

// expectedNodeResource is the declared node inventory's command name.
const expectedNodeResource = "expected-node"

// imagePolicyResource is the command name of the policies that limit the containers' images.
const imagePolicyResource = "image-policy"

// dumpOrder is ResourceSpecs with the declared node inventory first: an apply
// that names a node checks it against the declared nodes (container refuses a
// node no declared or connected workload node matches), so on a control plane
// with no node connected yet the inventory has to be in place before them.
func dumpOrder() []ResourceSpec {
	out := make([]ResourceSpec, 0, len(ResourceSpecs))
	for _, r := range ResourceSpecs {
		if r.Command == expectedNodeResource {
			out = append(out, r)
		}
	}
	for _, r := range ResourceSpecs {
		if r.Command != expectedNodeResource {
			out = append(out, r)
		}
	}
	return out
}

func scalarArgType(t string) bool {
	return t == "string" || t == "bool" || t == "time.Duration" ||
		strings.HasPrefix(t, "uint") || strings.HasPrefix(t, "int")
}

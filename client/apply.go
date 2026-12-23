package client

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/goccy/go-yaml"
	"github.com/on-keyday/kscale/protobuf/wire"
)

// ApplyEntry is one declarative resource in a yaml config: `resource` selects the
// resource by command_name, the remaining keys are its apply args (field -> value).
//
//   - resource: vip
//     vip: 192.0.2.10
//   - resource: secret
//     value: 0123456789abcdef
type ApplyEntry map[string]any

// ApplyResult is the per-entry outcome of ApplyConfig.
type ApplyResult struct {
	Resource string
	Output   string
	Err      error
}

// Delivery returns where a successful apply's change went, for a resource whose
// apply reports it (ResourceSpec.Delivery): pushed, the nodes its push reached,
// and pending, the declared nodes that are not connected and get it when they
// connect. reported is false for another resource and for a failed apply.
func (r ApplyResult) Delivery() (pushed, pending []string, reported bool) {
	if r.Err != nil || !deliveryResource(r.Resource) {
		return nil, nil, false
	}
	var resp struct {
		PushedTo  []string `json:"pushed_to"`
		PendingOn []string `json:"pending_on"`
	}
	if json.Unmarshal([]byte(r.Output), &resp) != nil {
		return nil, nil, false
	}
	return resp.PushedTo, resp.PendingOn, true
}

// CapacityNotes returns what a successful container apply noted about the capacity
// of its nodes (capacity_notes); empty for another resource.
func (r ApplyResult) CapacityNotes() []string {
	var resp struct {
		CapacityNotes []string `json:"capacity_notes"`
	}
	if r.Err != nil || json.Unmarshal([]byte(r.Output), &resp) != nil {
		return nil
	}
	return resp.CapacityNotes
}

// OutsideContainers returns the declared containers that a successful image-policy apply
// found no policy to allow (outside); empty for another resource.
func (r ApplyResult) OutsideContainers() []string {
	var resp struct {
		Outside []string `json:"outside"`
	}
	if r.Err != nil || r.Resource != imagePolicyResource || json.Unmarshal([]byte(r.Output), &resp) != nil {
		return nil
	}
	return resp.Outside
}

// DeleteNote returns what a successful delete of an image policy said besides its name
// (note): that no policy is left. Empty for another resource. Resource is a set's member,
// "<resource>/<key>".
func (r ApplyResult) DeleteNote() string {
	var resp struct {
		Note string `json:"note"`
	}
	if r.Err != nil || !strings.HasPrefix(r.Resource, imagePolicyResource+"/") || json.Unmarshal([]byte(r.Output), &resp) != nil {
		return ""
	}
	return resp.Note
}

func deliveryResource(command string) bool {
	for _, s := range ResourceSpecs {
		if s.Command == command {
			return s.Delivery
		}
	}
	return false
}

// ApplyConfig reads a yaml list of declarative resources and applies each via the
// generated DispatchResource(resource, "apply", args) — kubectl-apply style. It is
// driven entirely by the generated ResourceSpecs: each entry must name a resource
// with an `apply` action, and its keys are validated against that action's args.
// No per-resource code — a new declarative resource is appliable for free.
func ApplyConfig(ctx context.Context, src *wire.StreamSource, data []byte) ([]ApplyResult, error) {
	entries, err := parseEntries(data)
	if err != nil {
		return nil, err
	}
	var results []ApplyResult
	for i, e := range entries {
		res, args, err := validateEntry(i, e)
		if err != nil {
			return results, err
		}
		out, err := DispatchResource(ctx, src, res, "apply", args)
		results = append(results, ApplyResult{Resource: res, Output: out, Err: err})
		if err != nil {
			return results, fmt.Errorf("entry %d (%s) apply: %w", i, res, err)
		}
	}
	return results, nil
}

// ValidateConfig checks a yaml-apply config OFFLINE (no connection): the document
// shape plus each entry's resource + arg names against the generated ResourceSpecs.
// Returns one message per problem (empty slice = valid). Same checks ApplyConfig
// runs, so a clean ValidateConfig means apply won't be rejected for shape/args.
func ValidateConfig(data []byte) []string {
	entries, err := parseEntries(data)
	if err != nil {
		return []string{err.Error()}
	}
	var problems []string
	for i, e := range entries {
		if _, _, err := validateEntry(i, e); err != nil {
			problems = append(problems, err.Error())
		}
	}
	return problems
}

func parseEntries(data []byte) ([]ApplyEntry, error) {
	var entries []ApplyEntry
	if err := yaml.Unmarshal(data, &entries); err != nil {
		return nil, fmt.Errorf("parse yaml: %w", err)
	}
	return entries, nil
}

// validateEntry checks one entry against ResourceSpecs (resource present, has an
// `apply` action, all keys are valid apply args) and returns its (resource, args).
// ParsedEntry is one validated yaml-apply entry: the resource (command_name) and its
// apply args as strings.
type ParsedEntry struct {
	Resource string
	Args     map[string]string
}

// ParseApplyEntries parses a yaml-apply document into validated (resource, args) pairs
// — the same parse + per-entry validation ApplyConfig runs, with no connection. Used
// by the TUI to load an existing file into its document builder, and to re-open an
// entry for editing.
func ParseApplyEntries(data []byte) ([]ParsedEntry, error) {
	entries, err := parseEntries(data)
	if err != nil {
		return nil, err
	}
	out := make([]ParsedEntry, 0, len(entries))
	for i, e := range entries {
		res, args, err := validateEntry(i, e)
		if err != nil {
			return nil, err
		}
		out = append(out, ParsedEntry{Resource: res, Args: args})
	}
	return out, nil
}

func validateEntry(i int, e ApplyEntry) (string, map[string]string, error) {
	res, _ := e["resource"].(string)
	if res == "" {
		return "", nil, fmt.Errorf("entry %d: missing `resource`", i)
	}
	spec, ok := ActionSpecFor(res, "apply")
	if !ok {
		return "", nil, fmt.Errorf("entry %d: resource %q has no `apply` action (not declarative?)", i, res)
	}
	allowed := map[string]bool{}
	for _, a := range spec.Args {
		allowed[a.Name] = true
	}
	args := map[string]string{}
	for k, v := range e {
		if k == "resource" {
			continue
		}
		if !allowed[k] {
			return "", nil, fmt.Errorf("entry %d (%s): unknown arg %q (apply accepts %v)", i, res, k, argNames(spec))
		}
		args[k] = fmt.Sprint(v)
	}
	return res, args, nil
}

func argNames(s ActionSpec) []string {
	out := make([]string, len(s.Args))
	for i, a := range s.Args {
		out[i] = a.Name
	}
	return out
}

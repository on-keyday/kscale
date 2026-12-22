package nodewatch

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Finding is one anomaly a rule detected. Key identifies it across passes (so the
// alerter can tell "new" from "still there"); Text is the human-readable detail and
// may change from pass to pass.
type Finding struct {
	Key  string
	Text string
	// Level, for a rule that grades its finding: a higher one than was last sent is
	// worth a new notice although the Key is not new.
	Level int
}

// ToolCaller runs one read-only tool by name with no arguments and returns its raw
// JSON result — the same tools (and ABAC) the LLM uses.
type ToolCaller func(ctx context.Context, tool string) (string, error)

// RuleTools are the read tools a Monitor's rule caller must make available: the ones
// CheckRules calls, plus open_port_list for the sources notices redact.
var RuleTools = []string{"node_list", "expected_node_list", "container_diff", "wasm_diff", "open_port_diff", "vip_list", "open_port_list"}

// CheckRules runs the deterministic checks: they decide WHETHER to alert, so a
// misjudging (or log-injected) model cannot raise or suppress an alert on its own.
// A check that cannot run yields a "check:<tool>" finding rather than silence.
// Findings are sorted by Key.
func CheckRules(ctx context.Context, call ToolCaller) []Finding {
	var out []Finding
	fail := func(tool string, err error) {
		out = append(out, Finding{Key: "check:" + tool, Text: fmt.Sprintf("check %s failed: %v", tool, err)})
	}
	get := func(tool string, v any) bool {
		raw, err := call(ctx, tool)
		if err != nil {
			fail(tool, err)
			return false
		}
		if err := json.Unmarshal([]byte(raw), v); err != nil {
			fail(tool, fmt.Errorf("unparseable result: %w", err))
			return false
		}
		return true
	}

	// node: declared-but-absent (NotConnected), Error, or not Running although its
	// declared run-state is "running". A Stopped node with no declared run-state (or
	// "stopped") is stopped on purpose.
	var expected struct {
		Items []struct {
			CommonName string `json:"common_name"`
			DesiredRun string `json:"desired_run"`
		} `json:"items"`
	}
	desiredRun := map[string]string{}
	if get("expected_node_list", &expected) {
		for _, e := range expected.Items {
			desiredRun[e.CommonName] = e.DesiredRun
		}
	}
	var nodes struct {
		Items []struct {
			CommonName string `json:"common_name"`
			AppStatus  string `json:"app_status"`
		} `json:"items"`
	}
	if get("node_list", &nodes) {
		for _, n := range nodes.Items {
			bad := n.AppStatus == "NotConnected" || n.AppStatus == "Error" ||
				(n.AppStatus != "Running" && desiredRun[n.CommonName] == "running")
			if bad {
				out = append(out, Finding{Key: "node:" + n.CommonName,
					Text: fmt.Sprintf("node %s is %s", n.CommonName, n.AppStatus)})
			}
		}
	}

	// drift: every diff line is "<subject>: <detail>". Key on the subject only — the
	// detail carries values that change every pass (e.g. "retry in 12s").
	for _, d := range []struct{ tool, prefix string }{
		{"container_diff", "container"}, {"wasm_diff", "wasm"}, {"open_port_diff", "open_port"},
	} {
		var diff struct {
			Entries []string `json:"entries"`
		}
		if !get(d.tool, &diff) {
			continue
		}
		for _, e := range diff.Entries {
			subject, _, _ := strings.Cut(e, ": ")
			out = append(out, Finding{Key: d.prefix + ":" + subject, Text: d.prefix + " drift: " + e})
		}
	}

	// vip: a declared VIP that no node has applied. Where it SHOULD be applied is
	// not in vip_list, so anything finer is left to the model.
	var vips struct {
		Items []struct {
			VIP       string   `json:"vip"`
			AppliedOn []string `json:"applied_on"`
		} `json:"items"`
	}
	if get("vip_list", &vips) {
		for _, v := range vips.Items {
			if len(v.AppliedOn) == 0 {
				out = append(out, Finding{Key: "vip:" + v.VIP, Text: fmt.Sprintf("VIP %s is applied on no node", v.VIP)})
			}
		}
	}

	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

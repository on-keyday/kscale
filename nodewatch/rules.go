package nodewatch

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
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
	// KeepLevel: a level that was told is not over yet while this is as high, although
	// Level is lower again. Reaching it once more is then no news.
	KeepLevel int
	// LevelFell: a higher level that was told is over, so that reaching it once more is
	// news, also when no notice goes out in between.
	LevelFell bool
	// Settling: it may pass by itself. Not told before it is seen without this, but one
	// already told is not resolved by it either (its age starts anew when the control
	// plane does).
	Settling bool
	// Node, if set, is the common name of the node that the finding is about, and says
	// that the node's having just connected explains it: what is missing may be on its
	// way. Monitor makes such a finding Settling for a while (settleReconnected).
	Node string
}

// ToolCaller runs one read-only tool by name with no arguments and returns its raw
// JSON result — the same tools (and ABAC) the LLM uses.
type ToolCaller func(ctx context.Context, tool string) (string, error)

// RuleTools are the read tools a Monitor's rule caller must make available: the ones
// CheckRules calls, plus open_port_list for the sources notices redact and
// connection_list for the nodes that just connected.
var RuleTools = []string{"node_list", "expected_node_list", "container_diff", "wasm_diff", "open_port_diff", "vip_list", "alert_list", "open_port_list", "connection_list"}

// drainForgotten is how long a node may be in maintenance (`node drain`) before
// that is a finding by itself: a reboot takes minutes, and nothing ends a drain but
// `node undrain`.
const drainForgotten = 2 * time.Hour

// CheckRules runs the deterministic checks: they decide WHETHER to alert, so a
// misjudging (or log-injected) model cannot raise or suppress an alert on its own.
// A check that cannot run yields a "check:<tool>" finding rather than silence.
// Findings are sorted by Key.
func CheckRules(ctx context.Context, call ToolCaller) []Finding {
	return checkRules(ctx, call, time.Now())
}

func checkRules(ctx context.Context, call ToolCaller, now time.Time) []Finding {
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
	// "stopped") is stopped on purpose. drain: a node that is otherwise fine but has
	// been in maintenance for longer than drainForgotten. undeclared: a node that is
	// connected although the inventory does not have it. (The control plane's
	// undeclared_node alert, below, also covers those that are not connected.)
	// node_list holds dataplane nodes only, so an
	// admin or a monitor never shows up here.
	var expected struct {
		Items []struct {
			CommonName string `json:"common_name"`
			DesiredRun string `json:"desired_run"`
			Revision   uint64 `json:"revision"`
			// The revision of an entry that node drain made for an undeclared node:
			// while it is still the entry's, nobody has declared the node.
			DrainEntryRevision uint64 `json:"drain_entry_revision"`
			Declared           bool   `json:"declared"`
		} `json:"items"`
	}
	desiredRun := map[string]string{}
	// listed is the nodes with an entry; inventory: someone keeps one, that is, apply
	// wrote an entry. Entries that only node start or drain made are no inventory, and
	// the nodes missing from them no finding. The control plane decides the same way
	// (service/expectednode Undeclared).
	listed, inventory := map[string]bool{}, false
	if get("expected_node_list", &expected) {
		for _, e := range expected.Items {
			desiredRun[e.CommonName] = e.DesiredRun
			if e.DrainEntryRevision == 0 || e.DrainEntryRevision != e.Revision {
				listed[e.CommonName] = true
				inventory = inventory || e.Declared || e.DesiredRun == ""
			}
		}
	}
	var nodes struct {
		Items []struct {
			CommonName string `json:"common_name"`
			AppStatus  string `json:"app_status"`
			DrainedAt  string `json:"drained_at"`
		} `json:"items"`
	}
	nodesRead := get("node_list", &nodes)
	if nodesRead {
		for _, n := range nodes.Items {
			if inventory && !listed[n.CommonName] && n.AppStatus != "NotConnected" {
				out = append(out, Finding{Key: "undeclared:" + n.CommonName,
					Text: fmt.Sprintf("node %s is connected but not in the declared inventory (declare it with expected-node apply; or, if it is out of service, see docs/node-retire.md)", n.CommonName)})
			}
			bad := n.AppStatus == "NotConnected" || n.AppStatus == "Error" ||
				(n.AppStatus != "Running" && desiredRun[n.CommonName] == "running")
			if bad {
				text := fmt.Sprintf("node %s is %s", n.CommonName, n.AppStatus)
				if n.DrainedAt != "" {
					text += " (in maintenance since " + n.DrainedAt + ")"
				}
				out = append(out, Finding{Key: "node:" + n.CommonName, Text: text})
			} else if n.DrainedAt != "" {
				if at, err := time.Parse(time.RFC3339, n.DrainedAt); err != nil || now.Sub(at) >= drainForgotten {
					out = append(out, Finding{Key: "drain:" + n.CommonName,
						Text: fmt.Sprintf("node %s is still in maintenance, since %s (node undrain ends it)", n.CommonName, n.DrainedAt)})
				}
			}
		}
	}

	// drift: every diff line is "<subject>: <detail>". Key on the subject only — the
	// detail carries values that change every pass (e.g. "retry in 12s"). A container's use
	// of disk ("<node> <name> disk: Disk/<reason>: ...") can stay a finding for long, so it
	// has a key apart from the container's other drift, by its reason: a size that could
	// not be measured must not hide that it is then too large.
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
			subject, detail, _ := strings.Cut(e, ": ")
			key := d.prefix + ":" + subject
			node := ""
			if awaitsPush(detail) {
				node, _, _ = strings.Cut(subject, " ")
			}
			if disk, ok := strings.CutPrefix(detail, "Disk/"); ok && d.tool == "container_diff" {
				reason, _, _ := strings.Cut(disk, ":")
				key = "container_disk:" + subject + " " + reason
			}
			out = append(out, Finding{Key: key, Text: d.prefix + " drift: " + e, Node: node})
		}
	}

	// vip: a declared VIP that no node has applied, though it is not on standby. Where it SHOULD be applied is
	// not in vip_list, so anything finer is left to the model.
	var vips struct {
		Items []struct {
			VIP       string   `json:"vip"`
			AppliedOn []string `json:"applied_on"`
			// Why the control plane gives it to no node; "" if it does.
			Standby string `json:"dns_withheld"`
		} `json:"items"`
	}
	if get("vip_list", &vips) {
		for _, v := range vips.Items {
			if len(v.AppliedOn) == 0 && v.Standby == "" {
				out = append(out, Finding{Key: "vip:" + v.VIP, Text: fmt.Sprintf("VIP %s is applied on no node", v.VIP)})
			}
		}
	}

	// alert: what the control plane's own evaluator found (package alert).
	var alerts struct {
		Items []cpAlert `json:"items"`
	}
	if get("alert_list", &alerts) {
		// What was read just now goes before an alert, which may be of half a minute ago.
		out = addAlerts(out, slices.DeleteFunc(alerts.Items, func(a cpAlert) bool {
			return a.Kind == alertAppError && nodesRead || a.Kind == alertUndeclaredNode && listed[a.Node]
		}))
	}

	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

// awaitsPush reports whether a line of container_diff or wasm_diff, without its subject,
// says no more than that something which the control plane sends to an agent once it has
// connected is not there: the container, the module, or the datapath object that a
// container's network needs. A container that exited, an update that failed or an error
// is not explained by that. Open ports are the router's, and their lines are none of these.
func awaitsPush(detail string) bool {
	switch detail {
	case "+missing (desired, not present)", "+missing (desired, not attached)":
		return true
	}
	if !strings.Contains(detail, "(LocalPorts/PodNotFenced: ") && !strings.Contains(detail, "(PodNetwork/NotInDatapath: ") {
		return false
	}
	for _, other := range []string{"state=EXITED", "state=UNKNOWN", "(update ", "(pull of ", "(Container/", "(limits: "} {
		if strings.Contains(detail, other) {
			return false
		}
	}
	return true
}

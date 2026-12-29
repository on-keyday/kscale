package nodewatch

import (
	"strings"
	"time"
)

// The kinds and the severity of package alert that are treated in a way of their own.
// Not imported: the control plane would come with it.
const (
	alertAppError         = "app_error"
	alertUndeclaredNode   = "undeclared_node"
	alertReconcileError   = "reconcile_error"
	alertResourceHigh     = "resource_high"
	alertMemoryLow        = "memory_low"
	alertDiskLow          = "disk_low"
	alertStatsStale       = "stats_stale"
	alertClockOffset      = "clock_offset"
	alertClockUnsynced    = "clock_unsynced"
	alertContainerRuntime = "container_runtime"
	alertVolumeFilesLeft  = "volume_files_left"
	alertObjectMismatch   = "object_mismatch"
	alertObjectOutdated   = "object_outdated"
	alertVipNotTaken      = "vip_not_taken"
	alertCritical         = "critical"
)

// cpAlert is one item of alert_list.
type cpAlert struct {
	Kind     string `json:"kind"`
	Severity string `json:"severity"`
	Node     string `json:"node"`
	Message  string `json:"message"`
	Age      string `json:"age"`
}

// alertSettle is how long an alert of a kind that comes and goes by itself (a build that
// takes the CPU, a push that the next one makes good, a connection that is about to end, a clock right after the host started, a container
// runtime that is restarted, files that somebody has the agent remove again, an eBPF
// object that is replaced node by node, or is applied right after its file was sent, a tunnel
// that netagent makes good at its next look) must have lasted to be told. A
// critical one, and the other kinds, are told at once.
var alertSettle = map[string]time.Duration{
	alertResourceHigh:     15 * time.Minute,
	alertMemoryLow:        15 * time.Minute,
	alertReconcileError:   5 * time.Minute,
	alertStatsStale:       5 * time.Minute,
	alertClockOffset:      5 * time.Minute,
	alertContainerRuntime: 5 * time.Minute,
	alertVolumeFilesLeft:  5 * time.Minute,
	alertVipNotTaken:      5 * time.Minute,
	alertClockUnsynced:    15 * time.Minute,
	alertObjectMismatch:   15 * time.Minute,
	alertObjectOutdated:   15 * time.Minute,
}

// hostAlerts are the kinds about the machine, which is the first label of a node's name.
// Each agent on it reports the same one.
var hostAlerts = map[string]bool{
	alertResourceHigh:  true,
	alertMemoryLow:     true,
	alertDiskLow:       true,
	alertClockOffset:   true,
	alertClockUnsynced: true,
}

// reconcileFindings is the rule that finds the same failure as a reconcile_error of the
// resource: the prefix of its keys, before the node.
var reconcileFindings = map[string]string{
	"container":   "container:",
	"wasm_module": "wasm:",
	"open_port":   "open_port:",
	"node_run":    "node:",
}

// maxAlertText bounds an alert's line: a notice leaves out a line that does not fit.
const maxAlertText = 180

// maxDiskLowText is maxAlertText for a disk_low, which names what uses the disk at its end:
// three names of up to 63 bytes fit. In a notice without room for it, it is cut like the
// others (noticeText).
const maxDiskLowText = 450

// addAlerts adds the control plane's alerts to what the rules found. A kind this binary
// does not know is a finding too. An event that a rule has found already is not added a
// second time; for a reconcile_error, the rule's finding gets the reason.
func addAlerts(out []Finding, alerts []cpAlert) []Finding {
	rules := len(out)
	at := map[string]int{}
	for i, f := range out {
		at[f.Key] = i
	}
	for _, a := range alerts {
		msg := strings.Join(strings.Fields(a.Message), " ") // one line
		limit := maxAlertText
		if a.Kind == alertDiskLow {
			limit = maxDiskLowText
		}
		f := Finding{Key: "alert:" + a.Kind + ":" + a.Node, Text: cutWords(a.Kind+" on "+a.Node+": "+msg, limit)}
		if a.Severity == alertCritical {
			f.Level = 1
		} else if age, err := time.ParseDuration(a.Age); err == nil && age < alertSettle[a.Kind] {
			f.Settling = true // an age that cannot be read does not hold it back
		}
		switch {
		case a.Kind == alertAppError:
			f.Key = "node:" + a.Node
		case a.Kind == alertUndeclaredNode:
			f.Key = "undeclared:" + a.Node // stays the same when the node disconnects
		case a.Kind == alertReconcileError:
			resource, _, _ := strings.Cut(a.Message, ": ")
			if i := findingOn(out[:rules], reconcileFindings[resource], a.Node); i >= 0 {
				text := out[i].Text
				if len(text)+len(msg) > maxAlertText {
					text = cutWords(text, maxAlertText/2)
				}
				out[i].Text = cutWords(text+" ("+msg+")", maxAlertText)
				// Told again if it was told without the reason: the failure may be about
				// more than what this finding names.
				out[i].Level = max(out[i].Level, 1)
				if !f.Settling {
					out[i].Node = "" // it has failed for longer than a new connection explains
				}
				continue
			}
			f.Key += ":" + resource
		case hostAlerts[a.Kind]:
			host, _, _ := strings.Cut(a.Node, ".")
			f.Key = "alert:" + a.Kind + ":" + host
		}
		i, known := at[f.Key]
		switch {
		case !known:
			at[f.Key] = len(out)
			out = append(out, f)
		case i >= rules && (f.Level > out[i].Level || out[i].Settling && !f.Settling): // of the agents of a host, the worst
			out[i] = f
		}
	}
	return out
}

// findingOn returns the index of the first finding whose key is prefix and node, alone or
// followed by a space and what on the node it is about; -1 if there is none.
func findingOn(fs []Finding, prefix, node string) int {
	if prefix == "" {
		return -1
	}
	for i, f := range fs {
		if rest, ok := strings.CutPrefix(f.Key, prefix+node); ok && (rest == "" || rest[0] == ' ') {
			return i
		}
	}
	return -1
}

// cutWords shortens s to at most limit bytes at a space, not inside a word: half an address
// would escape Redact.
func cutWords(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	const ell = " …"
	n := strings.LastIndexByte(s[:limit-len(ell)+1], ' ')
	return s[:max(n, 0)] + ell
}

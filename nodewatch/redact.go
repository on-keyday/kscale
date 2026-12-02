package nodewatch

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// redactMark replaces an open_port source address in outgoing notices. It is
// shorter than any IPv4 text (7+ bytes), so redaction never pushes a notice past
// the Alerter's MaxBytes.
const redactMark = "<src>"

// OpenPortSources returns the source addresses open_port entries are limited to
// ("proto:port@<ip>"), sorted and deduplicated. Such a source is typically the
// operator's own address: it may sit in the CP's state and the router's ACL, but
// it is not meant to travel further in notices.
func OpenPortSources(ctx context.Context, call ToolCaller) ([]string, error) {
	raw, err := call(ctx, "open_port_list")
	if err != nil {
		return nil, err
	}
	var list struct {
		Items []struct {
			Ports []string `json:"ports"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(raw), &list); err != nil {
		return nil, fmt.Errorf("open_port_list: unparseable result: %w", err)
	}
	seen := map[string]bool{}
	var out []string
	for _, it := range list.Items {
		for _, p := range it.Ports {
			if _, src, ok := strings.Cut(p, "@"); ok && src != "" && !seen[src] {
				seen[src] = true
				out = append(out, src)
			}
		}
	}
	sort.Strings(out)
	return out, nil
}

// redactSources replaces every occurrence of the sources in n's title and text.
// Longer addresses go first, so one that contains another (10.0.0.1 in 10.0.0.12)
// is replaced whole.
func redactSources(n Notice, sources []string) Notice {
	if len(sources) == 0 {
		return n
	}
	ordered := append([]string(nil), sources...)
	sort.Slice(ordered, func(i, j int) bool { return len(ordered[i]) > len(ordered[j]) })
	for _, s := range ordered {
		n.Title = strings.ReplaceAll(n.Title, s, redactMark)
		n.Text = strings.ReplaceAll(n.Text, s, redactMark)
	}
	return n
}

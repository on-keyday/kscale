package nodewatch

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
)

// CheckMetrics checks what Prometheus actually scrapes (metricsgw's merged
// exposition): it must parse, and every Running node must have samples in it
// (instance=<common name>). From 2026-11-16 to 12-03 one node's broken exposition
// blanked every node's metrics and nothing noticed
// (notes/bugs/bug_2026_12_03_metrics_down_since_g1.md). Nodes that are not
// Running are the node rule's business, not this one's.
//
// It also reports the nodes whose egress sessions are about to run out (egressRoom).
func CheckMetrics(ctx context.Context, call ToolCaller, scrape func(context.Context) (string, error)) []Finding {
	text, err := scrape(ctx)
	if err != nil {
		return []Finding{{Key: "metrics:scrape", Text: fmt.Sprintf("metrics: metricsgw not scrapeable: %v", err)}}
	}
	p := expfmt.NewTextParser(model.UTF8Validation)
	fams, err := p.TextToMetricFamilies(strings.NewReader(text))
	if err != nil {
		return []Finding{{Key: "metrics:parse", Text: fmt.Sprintf("metrics: metricsgw's exposition does not parse, so Prometheus records nothing at all: %v", err)}}
	}
	out := egressRoom(fams)
	seen := map[string]bool{}
	for _, f := range fams {
		for _, m := range f.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "instance" {
					seen[l.GetValue()] = true
				}
			}
		}
	}
	raw, err := call(ctx, "node_list")
	if err != nil {
		return out // the node rule reports check:node_list
	}
	var nodes struct {
		Items []struct {
			CommonName string `json:"common_name"`
			AppStatus  string `json:"app_status"`
		} `json:"items"`
	}
	if json.Unmarshal([]byte(raw), &nodes) != nil {
		return out
	}
	for _, n := range nodes.Items {
		if n.AppStatus == "Running" && !seen[n.CommonName] {
			out = append(out, Finding{Key: "metrics:" + n.CommonName, Node: n.CommonName,
				Text: fmt.Sprintf("metrics: node %s is Running but has no metrics in metricsgw (Prometheus records nothing for it)", n.CommonName)})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

// HTTPScrape returns a scrape func that GETs url (metricsgw's /metrics).
func HTTPScrape(url string) func(context.Context) (string, error) {
	client := &http.Client{Timeout: 30 * time.Second}
	return func(ctx context.Context) (string, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return "", err
		}
		resp, err := client.Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		if err != nil {
			return "", err
		}
		if resp.StatusCode != http.StatusOK {
			return "", fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body[:min(len(body), 200)])))
		}
		return string(body), nil
	}
}

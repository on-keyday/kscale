package nodewatch

import (
	"context"
	"errors"
	"strings"
	"testing"
)

const metricsNodes = `{"items":[
 {"common_name":"s1.net","app_status":"Running"},
 {"common_name":"g1.net","app_status":"Running"},
 {"common_name":"s2.dns","app_status":"NotConnected"}]}`

func scrapeOf(text string, err error) func(context.Context) (string, error) {
	return func(context.Context) (string, error) { return text, err }
}

// Every Running node must have samples in what Prometheus scrapes; a node with
// none, an unparsable exposition, or an unreachable metricsgw is a finding.
func TestCheckMetrics(t *testing.T) {
	call := fakeCaller(map[string]string{"node_list": metricsNodes}, nil)
	ctx := context.Background()

	healthy := "# TYPE up_x gauge\nup_x{instance=\"s1.net\"} 1\nup_x{instance=\"g1.net\"} 1\n"
	if f := CheckMetrics(ctx, call, scrapeOf(healthy, nil)); len(f) != 0 {
		t.Fatalf("healthy fleet: %+v", f)
	}

	missing := "# TYPE up_x gauge\nup_x{instance=\"s1.net\"} 1\n"
	f := CheckMetrics(ctx, call, scrapeOf(missing, nil))
	if len(f) != 1 || f[0].Key != "metrics:g1.net" || !strings.Contains(f[0].Text, "g1.net") {
		t.Fatalf("missing node: %+v (a NotConnected node is the node rule's, not this one's)", f)
	}

	// metricsgw names the node it could not read, in its own metrics: that is not a
	// metric of the node.
	outcome := missing + "# TYPE metricsgw_target_up gauge\nmetricsgw_target_up{target=\"s1.net\"} 1\nmetricsgw_target_up{target=\"g1.net\"} 0\n"
	if f := CheckMetrics(ctx, call, scrapeOf(outcome, nil)); len(f) != 1 || f[0].Key != "metrics:g1.net" {
		t.Fatalf("node that metricsgw could not read: %+v", f)
	}

	broken := "An error has occurred while serving metrics:\n\ncollected metric was collected before\n"
	f = CheckMetrics(ctx, call, scrapeOf(broken, nil))
	if len(f) != 1 || f[0].Key != "metrics:parse" {
		t.Fatalf("unparsable exposition: %+v", f)
	}

	f = CheckMetrics(ctx, call, scrapeOf("", errors.New("connection refused")))
	if len(f) != 1 || f[0].Key != "metrics:scrape" {
		t.Fatalf("unreachable metricsgw: %+v", f)
	}
}

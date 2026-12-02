package nodewatch

import (
	"context"
	"errors"
	"strings"
	"testing"
)

const testOpenPorts = `{"items":[{"acl_name":"100","ports":["tcp:8889","icmp:echo","tcp:8539@203.0.113.7"]}]}`

// An open_port source address (the operator's home, say) never leaves in a notice,
// wherever the text picked it up (the ACL listing, a router log line).
func TestMonitorRedactsOpenPortSources(t *testing.T) {
	sink := &recordSink{}
	m, _ := newTestMonitor(&mockModel{turns: []chatMessage{
		notifyTurn("warning", "ACL 100 = tcp:8889, tcp:8539@203.0.113.7; router: permit tcp host 203.0.113.7 host 192.0.2.1 eq 8539"),
		{Role: "assistant", Content: "done"},
	}}, map[string]string{
		"node_list":      `{"items":[{"common_name":"s2","app_status":"NotConnected"}]}`,
		"open_port_list": testOpenPorts,
	}, sink)

	if err := m.RunPass(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(sink.got) != 1 {
		t.Fatalf("want 1 notice, got %+v", sink.got)
	}
	txt := sink.got[0].Text
	if strings.Contains(txt, "203.0.113.7") {
		t.Fatalf("source address leaked: %q", txt)
	}
	if !strings.Contains(txt, "tcp:8539@<src>") || !strings.Contains(txt, "permit tcp host <src> host 192.0.2.1") {
		t.Fatalf("redaction mark missing: %q", txt)
	}
	if !strings.Contains(txt, "node s2 is NotConnected") {
		t.Fatalf("rule line lost: %q", txt)
	}
}

// When open_port_list cannot be read, the sources from the last good read still apply.
func TestMonitorRedactsWithLastKnownSources(t *testing.T) {
	sink := &recordSink{}
	results := map[string]string{"open_port_list": testOpenPorts}
	errs := map[string]error{}
	m, alerter := newTestMonitor(&mockModel{}, nil, sink)
	m.Rules = fakeCaller(results, errs)

	if err := m.RunPass(context.Background()); err != nil {
		t.Fatal(err)
	}
	errs["open_port_list"] = errors.New("cp unreachable")
	results["node_list"] = `{"items":[{"common_name":"s2","app_status":"NotConnected"}]}`
	alerter.RecordLLM(t0, "warning", "dial from 203.0.113.7 dropped")
	if err := m.RunPass(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(sink.got) != 1 {
		t.Fatalf("want 1 notice, got %+v", sink.got)
	}
	if txt := sink.got[0].Text; strings.Contains(txt, "203.0.113.7") || !strings.Contains(txt, "dial from <src> dropped") {
		t.Fatalf("not redacted with the last known sources: %q", txt)
	}
}

func TestOpenPortSources(t *testing.T) {
	got, err := OpenPortSources(context.Background(), fakeCaller(map[string]string{
		"open_port_list": `{"items":[{"acl_name":"100","ports":["tcp:8889","tcp:8539@203.0.113.7","udp:53@198.51.100.2","tcp:22@203.0.113.7"]}]}`,
	}, nil))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != "198.51.100.2,203.0.113.7" {
		t.Fatalf("sources %v", got)
	}
}

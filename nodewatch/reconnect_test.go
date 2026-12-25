package nodewatch

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/workload"
)

// reconnectSim is a Monitor over one node, s1, whose connection was made at connected.
type reconnectSim struct {
	t         *testing.T
	m         *Monitor
	sink      *recordSink
	now       time.Time
	connected time.Time
	tools     map[string]string
	errs      map[string]error
	metrics   string
}

const (
	noSamples   = "# TYPE up gauge\nup{instance=\"other\"} 1\n"
	withSamples = "# TYPE ksdk_network_interface_tx_bytes_total counter\n" +
		"ksdk_network_interface_tx_bytes_total{instance=\"s1\",interface=\"eth0\"} 1\n" +
		"# TYPE ksdk_network_interface_tx_packets_total counter\n" +
		"ksdk_network_interface_tx_packets_total{instance=\"s1\",interface=\"eth0\"} 1\n"
)

func newReconnectSim(t *testing.T) *reconnectSim {
	s := &reconnectSim{t: t, sink: &recordSink{}, now: t0, connected: t0.Add(-24 * time.Hour), metrics: withSamples,
		tools: map[string]string{"node_list": `{"items":[{"common_name":"s1","app_status":"Running"}]}`}, errs: map[string]error{}}
	s.m, _ = newTestMonitor(errModel{}, nil, s.sink)
	s.m.Now = func() time.Time { return s.now }
	s.m.Egress = NewEgressRule()
	s.m.MetricsScrape = func(context.Context) (string, error) { return s.metrics, nil }
	return s
}

// pass runs one pass, after later, and returns the text of its notices.
func (s *reconnectSim) pass(later time.Duration) string {
	s.t.Helper()
	s.now = s.now.Add(later)
	s.tools["connection_list"] = `{"items":[{"common_name":"","age":"1s"},{"common_name":"s1","age":"` + s.now.Sub(s.connected).String() + `"}]}`
	s.m.Rules = fakeCaller(s.tools, s.errs)
	s.sink.got = nil
	_ = s.m.RunPass(context.Background())
	var out []string
	for _, n := range s.sink.got {
		out = append(out, n.Text)
	}
	return strings.Join(out, "\n")
}

func (s *reconnectSim) reconnect() { s.connected = s.now }

func (s *reconnectSim) wantQuiet(got, when string) {
	s.t.Helper()
	if got != "" {
		s.t.Errorf("%s: told %q", when, got)
	}
}

func (s *reconnectSim) wantTold(got, when string, texts ...string) {
	s.t.Helper()
	for _, text := range texts {
		if !strings.Contains(got, text) {
			s.t.Errorf("%s: told %q, want %q", when, got, text)
		}
	}
}

const (
	noCounters = "s1 is Running but reports no send counters"
	noMetrics  = "s1 is Running but has no metrics"
	noObject   = "no datapath object loaded"
	drifted    = `{"entries":["s1 web: (LocalPorts/PodNotFenced: local_ports not published: netdp: no datapath object loaded (dp_object slot netdp); failed 2 times in 20s)"]}`
)

// What a node lacks right after it connected is told only if the next pass still finds it.
func TestReconnectedNodeSettles(t *testing.T) {
	for _, lasts := range []bool{false, true} {
		s := newReconnectSim(t)
		s.wantQuiet(s.pass(0), "healthy")
		s.reconnect()
		s.metrics, s.tools["container_diff"] = noSamples, drifted
		s.wantQuiet(s.pass(30*time.Second), "just connected")
		if lasts {
			s.wantTold(s.pass(10*time.Minute), "still so", noCounters, noMetrics, noObject)
			continue
		}
		s.metrics, s.tools["container_diff"] = withSamples, "{}"
		s.wantQuiet(s.pass(10*time.Minute), "passed by itself")
	}
}

// The same on a node that has been connected for long does not wait, nor does it when the
// connections cannot be read.
func TestConnectedNodeDoesNotSettle(t *testing.T) {
	for _, denied := range []bool{false, true} {
		s := newReconnectSim(t)
		if denied {
			s.reconnect()
			s.errs["connection_list"] = errors.New("denied")
		}
		s.metrics, s.tools["container_diff"], s.tools["wasm_diff"] = noSamples, drifted, `{"entries":["s1 module 1: +missing (desired, not attached)"]}`
		s.wantTold(s.pass(30*time.Second), "first pass", noCounters, noMetrics, noObject, "module 1")
	}
}

// A node that connects anew before every pass does not keep what it lacks from being told.
func TestFlappingNodeIsTold(t *testing.T) {
	s := newReconnectSim(t)
	s.tools["container_diff"] = drifted
	s.reconnect()
	s.wantQuiet(s.pass(30*time.Second), "first")
	s.now = s.now.Add(2 * time.Minute)
	s.reconnect()
	s.wantQuiet(s.pass(30*time.Second), "3 minutes")
	s.now = s.now.Add(2 * time.Minute)
	s.reconnect()
	s.wantTold(s.pass(30*time.Second), "over 5 minutes", noObject)
}

// What was told before the node connected anew is neither resolved nor told again by that.
func TestReconnectDoesNotResolve(t *testing.T) {
	s := newReconnectSim(t)
	s.metrics = noSamples
	s.wantTold(s.pass(0), "long connected", noCounters)
	s.reconnect()
	s.wantQuiet(s.pass(30*time.Second), "connected anew")
}

// What a reconnect does not explain is told at once: the node's state, the router's
// ports, disk use, and a drift that the control plane has failed to mend for long.
func TestReconnectHoldsNothingElseBack(t *testing.T) {
	for _, c := range []struct{ tool, result, want string }{
		{"node_list", `{"items":[{"common_name":"s1","app_status":"Error"}]}`, "node s1 is Error"},
		{"open_port_diff", `{"entries":["s1 acl: tcp:1"]}`, "s1 acl"},
		{"container_diff", `{"entries":["s1 web disk: Disk/QuotaExceeded: too much"]}`, "too much"},
		{"container_diff", `{"entries":["s1 web: state=EXITED (exit 3 Error, restarts=2)"]}`, "exit 3"},
	} {
		s := newReconnectSim(t)
		s.reconnect()
		s.tools[c.tool] = c.result
		s.wantTold(s.pass(30*time.Second), c.tool, c.want)
	}

	for age, told := range map[string]bool{"1s": false, "1h0m0s": true} {
		s := newReconnectSim(t)
		s.reconnect()
		s.tools["container_diff"] = `{"entries":["s1 web: +missing (desired, not present)"]}`
		s.tools["alert_list"] = `{"items":[{"kind":"reconcile_error","severity":"warning","node":"s1","message":"container: no such secret","age":"` + age + `"}]}`
		if got := s.pass(30 * time.Second); strings.Contains(got, "no such secret") != told {
			t.Errorf("reconcile error of %s: told %q", age, got)
		}
	}
}

// With passes closer to each other than reconnectSettle, the age of the connection releases
// what was not there at first.
func TestSettlingEndsWithTheConnectionsAge(t *testing.T) {
	s := newReconnectSim(t)
	s.reconnect()
	s.wantQuiet(s.pass(3*time.Minute), "nothing missing")
	s.tools["wasm_diff"] = `{"entries":["s1 module 1: +missing (desired, not attached)"]}`
	s.wantQuiet(s.pass(1*time.Minute), "4 minutes")
	s.wantTold(s.pass(1*time.Minute), "5 minutes", "module 1")
}

func TestAwaitsPush(t *testing.T) {
	notFenced := "(" + workload.AreaLocalPorts + "/" + workload.ReasonPodNotFenced + ": m; failed 2 times in 20s)"
	notReady := "(" + workload.AreaPodNetwork + "/" + workload.ReasonNotInDatapath + ": m)"
	for detail, want := range map[string]bool{
		"+missing (desired, not present)":  true,
		"+missing (desired, not attached)": true,
		notFenced:                          true,
		"state=CREATED " + notReady:        true,
		"+missing (desired, not present; Container/CreateFailed: m)":           false,
		"-extra (present, not desired)":                                        false,
		"state=EXITED (exit 3 Error, restarts=2) " + notFenced:                 false,
		"(update rolled back to the last healthy declaration: m) " + notFenced: false,
		"(pull of i failed: m, retry in 3s) " + notFenced:                      false,
		"state=CREATED (Container/StartFailed: m) " + notReady:                 false,
		"withheld (m)":             false,
		"ERROR m":                  false,
		"image desired=a actual=b": false,
	} {
		if got := awaitsPush(detail); got != want {
			t.Errorf("%q: %v, want %v", detail, got, want)
		}
	}
}

func TestConnectionListIsARuleTool(t *testing.T) {
	if !slices.Contains(RuleTools, "connection_list") {
		t.Error("the rules cannot tell which node just connected")
	}
}

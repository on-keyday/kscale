package nodewatch

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/workload/podnet"
)

// egressSim feeds an EgressRule one pass every 10 minutes from simulated counters.
type egressSim struct {
	t     *testing.T
	rule  *EgressRule
	now   time.Time
	bytes map[string]float64 // interface -> counter
	pkts  map[string]float64
}

func newEgressSim(t *testing.T) *egressSim {
	return &egressSim{t: t, rule: NewEgressRule(), now: t0, bytes: map[string]float64{}, pkts: map[string]float64{}}
}

const egressStep = 10 * time.Minute

func egressNodes(status string) ToolCaller {
	return fakeCaller(map[string]string{
		"node_list": `{"items":[{"common_name":"s1.net","app_status":"` + status + `"}]}`}, nil)
}

func (s *egressSim) exposition() string {
	var b strings.Builder
	b.WriteString("# TYPE ksdk_network_interface_tx_bytes_total counter\n")
	for i, v := range s.bytes {
		fmt.Fprintf(&b, "ksdk_network_interface_tx_bytes_total{instance=\"s1.net\",interface=%q} %g\n", i, v)
	}
	b.WriteString("# TYPE ksdk_network_interface_tx_packets_total counter\n")
	for i, v := range s.pkts {
		fmt.Fprintf(&b, "ksdk_network_interface_tx_packets_total{instance=\"s1.net\",interface=%q} %g\n", i, v)
	}
	return b.String()
}

// send advances one pass in which iface sent at mbps / pps, and checks.
func (s *egressSim) send(iface string, mbps, pps float64) []Finding {
	s.t.Helper()
	s.now = s.now.Add(egressStep)
	s.bytes[iface] += mbps * 1e6 / 8 * egressStep.Seconds()
	s.pkts[iface] += pps * egressStep.Seconds()
	return s.check()
}

func (s *egressSim) check() []Finding {
	return s.rule.Check(context.Background(), s.now, egressNodes("Running"), scrapeOf(s.exposition(), nil))
}

func (s *egressSim) wantNone(fs []Finding, when string) {
	s.t.Helper()
	if len(fs) != 0 {
		s.t.Fatalf("%s: want no findings, got %v", when, fs)
	}
}

func (s *egressSim) wantKey(fs []Finding, key, when string) Finding {
	s.t.Helper()
	if len(fs) != 1 || fs[0].Key != key {
		s.t.Fatalf("%s: want only %s, got %v", when, key, fs)
	}
	return fs[0]
}

// steady runs n passes at a constant rate, none of which may be a finding.
func (s *egressSim) steady(n int, mbps, pps float64) {
	s.t.Helper()
	for i := range n {
		s.wantNone(s.send("eth0", mbps, pps), fmt.Sprintf("steady pass %d", i))
	}
}

func TestEgressSteadyIsNoFinding(t *testing.T) {
	newEgressSim(t).steady(200, 9, 9000) // well over the floors, but always so
}

func TestEgressSustainedSpike(t *testing.T) {
	s := newEgressSim(t)
	s.steady(10, 10, 1000)
	s.wantNone(s.send("eth0", 100, 1000), "first pass over")
	f := s.wantKey(s.send("eth0", 100, 1000), "egress:s1.net/eth0", "second pass over")
	if !strings.Contains(f.Text, "100.0 Mbps") || !strings.Contains(f.Text, "10.0 Mbps") {
		t.Fatalf("text lacks the rate or the baseline: %q", f.Text)
	}
	// The spike is not learned: it stays a finding for as long as it lasts.
	for range 300 {
		s.wantKey(s.send("eth0", 100, 1000), "egress:s1.net/eth0", "still over")
	}
	// It closes only when the last four passes were all normal: a rate around the line
	// must not alternate between "new" and "resolved".
	for range 3 {
		s.wantKey(s.send("eth0", 10, 1000), "egress:s1.net/eth0", "normal pass")
	}
	s.wantKey(s.send("eth0", 100, 1000), "egress:s1.net/eth0", "over again")
	for range 3 {
		s.wantKey(s.send("eth0", 10, 1000), "egress:s1.net/eth0", "normal pass")
	}
	s.wantNone(s.send("eth0", 10, 1000), "back to normal")
}

// A flood that pauses is still one: every other pass, or every third.
func TestEgressIntermittent(t *testing.T) {
	for _, pause := range []int{1, 2} {
		s := newEgressSim(t)
		s.steady(10, 10, 1000)
		s.wantNone(s.send("eth0", 100, 1000), "first burst")
		s.steady(pause, 10, 1000)
		for range 5 {
			s.wantKey(s.send("eth0", 100, 1000), "egress:s1.net/eth0", "burst")
			for range pause {
				s.wantKey(s.send("eth0", 10, 1000), "egress:s1.net/eth0", "pause")
			}
		}
	}
}

// The line is Ratio times the baseline, for the passes it takes to open a finding.
func TestEgressRatio(t *testing.T) {
	s := newEgressSim(t)
	s.steady(10, 10, 1000)
	for range 6 {
		s.wantNone(s.send("eth0", 39, 1000), "3.9x")
	}
	s = newEgressSim(t)
	s.steady(10, 10, 1000)
	s.send("eth0", 41, 1000)
	s.wantKey(s.send("eth0", 41, 1000), "egress:s1.net/eth0", "4.1x")
}

// A flood already going on when the NIC is first seen is found, and never learned.
func TestEgressFloodWhileLearning(t *testing.T) {
	for _, learned := range []int{0, 1, 2} {
		s := newEgressSim(t)
		s.wantNone(s.send("eth0", 50, 1000), "first reading")
		s.steady(learned, 1, 100)
		s.wantNone(s.send("eth0", 50, 1000), "first pass over")
		for range 50 {
			f := s.wantKey(s.send("eth0", 50, 1000), "egress:s1.net/eth0", "flood")
			if !strings.Contains(f.Text, "no baseline yet") {
				t.Fatalf("text %q", f.Text)
			}
		}
	}
	// In packets only.
	s := newEgressSim(t)
	s.send("eth0", 5, 10001)
	s.send("eth0", 5, 10001)
	s.wantKey(s.send("eth0", 5, 10001), "egress:s1.net/eth0", "pps flood")
}

// No climb is slow enough to be learned past NormalMax.
func TestEgressSlowClimb(t *testing.T) {
	s := newEgressSim(t)
	s.steady(10, 1, 100)
	for mbps := 1.0; mbps < 45; mbps *= 1.01 {
		if f := s.send("eth0", mbps, 100); len(f) > 0 {
			return
		}
	}
	t.Fatal("climbed to 45 Mbps without a finding")
}

// The mean over passes without a reading is diluted: it must be neither learned nor
// taken for the end of a flood, however the readings were lost.
func TestEgressGap(t *testing.T) {
	ctx := context.Background()
	lost := map[string]func(s *egressSim) []Finding{
		"scrape down": func(s *egressSim) []Finding {
			return s.rule.Check(ctx, s.now, egressNodes("Running"), scrapeOf("", errors.New("down")))
		},
		"only this node missing": func(s *egressSim) []Finding {
			other := strings.ReplaceAll(s.exposition(), "s1.net", "s2.net")
			return s.rule.Check(ctx, s.now, egressNodes("Running"), scrapeOf(other, nil))
		},
	}
	for name, lose := range lost {
		// gap: 5 passes without a reading, the first of them flooded at mbps, then a
		// reading.
		gap := func(s *egressSim, mbps float64) []Finding {
			s.bytes["eth0"] += (mbps - 1) * 1e6 / 8 * egressStep.Seconds()
			for range 5 {
				s.now = s.now.Add(egressStep)
				s.bytes["eth0"] += 1e6 / 8 * egressStep.Seconds()
				s.pkts["eth0"] += 100 * egressStep.Seconds()
				if _, ok := findByKey(lose(s), map[bool]string{true: "check:egress", false: "check:egress:s1.net"}[name == "scrape down"]); !ok {
					s.t.Fatalf("%s: a lost reading is silent", name)
				}
			}
			return s.send("eth0", 1, 100)
		}
		s := newEgressSim(t)
		s.steady(10, 1, 100)
		before := *s.rule.nics["s1.net/eth0"]
		s.wantNone(gap(s, 20), name+": diluted under the line")
		if after := *s.rule.nics["s1.net/eth0"]; after.Learned != before.Learned || after.Bps != before.Bps {
			t.Fatalf("%s: the gap was learned: %+v, before %+v", name, after, before)
		}
		s.steady(1, 1, 100)
		if s.rule.nics["s1.net/eth0"].Learned != before.Learned+1 {
			t.Fatalf("%s: learning did not resume after the gap", name)
		}

		// An open finding is not closed by gaps.
		s.send("eth0", 100, 1000)
		s.wantKey(s.send("eth0", 100, 1000), "egress:s1.net/eth0", name+": flood")
		for range 5 {
			s.wantKey(gap(s, 1), "egress:s1.net/eth0", name+": gaps while open")
		}

		// A gap whose mean is over the line anyway counts.
		s = newEgressSim(t)
		s.steady(10, 1, 100)
		s.wantNone(gap(s, 500), name+": one flooded gap")
		s.wantKey(gap(s, 500), "egress:s1.net/eth0", name+": two flooded gaps")
	}
}

// Counters that do not move are an agent that cannot read them, not a quiet NIC: they
// close nothing and are not learned.
func TestEgressFrozenCounters(t *testing.T) {
	s := newEgressSim(t)
	s.steady(10, 10, 1000)
	s.send("eth0", 100, 1000)
	s.send("eth0", 100, 1000)
	learned := s.rule.nics["s1.net/eth0"].Learned
	for range 10 {
		s.wantKey(s.send("eth0", 0, 0), "egress:s1.net/eth0", "frozen")
	}
	if got := s.rule.nics["s1.net/eth0"].Learned; got != learned {
		t.Fatalf("frozen counters were learned: %d rates, before %d", got, learned)
	}
}

// One uplink of several that stops being reported is not silent.
func TestEgressOneNICMissing(t *testing.T) {
	s := newEgressSim(t)
	for range 5 {
		s.bytes["eth1"] += 1e6
		s.pkts["eth1"] += 1000
		s.steady(1, 1, 100)
	}
	delete(s.bytes, "eth1")
	s.wantKey(s.send("eth0", 1, 100), "check:egress:s1.net/eth1", "eth1 gone")
	s.wantKey(s.check(), "check:egress:s1.net/eth1", "eth1 still gone")
}

// A restart loses neither an open finding nor the baseline.
func TestEgressRestart(t *testing.T) {
	restart := func(s *egressSim) {
		path := s.rule.StatePath
		s.rule = NewEgressRule()
		s.rule.StatePath = path
	}
	s := newEgressSim(t)
	s.rule.StatePath = filepath.Join(t.TempDir(), "egress.json")
	s.steady(10, 1, 100)
	s.send("eth0", 8, 1000) // under NormalMax: only the baseline tells
	restart(s)
	s.wantKey(s.send("eth0", 8, 1000), "egress:s1.net/eth0", "second pass over, after a restart")
	restart(s)
	s.wantKey(s.check(), "egress:s1.net/eth0", "open finding after a restart")
	for range 3 {
		s.wantKey(s.send("eth0", 1, 100), "egress:s1.net/eth0", "normal pass")
	}

	s.wantNone(s.send("eth0", 1, 100), "closed")
	learned := s.rule.nics["s1.net/eth0"].Learned
	restart(s)
	s.wantNone(s.send("eth0", 1, 100), "a quick restart")
	if got := s.rule.nics["s1.net/eth0"].Learned; got != learned+1 {
		t.Fatalf("not learning after a quick restart: %d rates, before %d", got, learned)
	}
	// A longer one is a gap.
	restart(s)
	s.now = s.now.Add(2 * egressStep)
	s.wantNone(s.send("eth0", 3, 100), "a slow restart")
	if got := s.rule.nics["s1.net/eth0"].Learned; got != learned+1 {
		t.Fatalf("the restart's gap was learned: %d rates, before %d", got, learned+1)
	}

	if err := os.WriteFile(s.rule.StatePath, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	restart(s)
	s.wantKey(s.check(), "check:egress-state", "unreadable state")
	s.wantNone(s.send("eth0", 1, 100), "state written anew")
	s.rule.StatePath = filepath.Join(t.TempDir(), "gone", "egress.json")
	s.wantKey(s.send("eth0", 1, 100), "check:egress-state", "state not writable")
}

// Small packets: a flood that is only visible in pps.
func TestEgressPacketRateAlone(t *testing.T) {
	s := newEgressSim(t)
	s.steady(10, 1, 300)
	s.send("eth0", 4, 8000)
	s.wantKey(s.send("eth0", 4, 8000), "egress:s1.net/eth0", "pps spike")
}

func TestEgressSingleSpikeIsNoFinding(t *testing.T) {
	s := newEgressSim(t)
	s.steady(10, 10, 1000)
	for range 5 {
		s.wantNone(s.send("eth0", 500, 50000), "one pass over")
		s.steady(3, 10, 1000)
	}
}

func TestEgressCounterReset(t *testing.T) {
	s := newEgressSim(t)
	s.steady(10, 10, 1000)
	for range 3 {
		s.bytes["eth0"], s.pkts["eth0"] = 0, 0
		s.wantNone(s.send("eth0", 10, 1000), "reset")
		s.steady(3, 10, 1000)
	}
	s.steady(3, 10, 1000)
	// The baseline survives the reset.
	s.send("eth0", 100, 1000)
	s.wantKey(s.send("eth0", 100, 1000), "egress:s1.net/eth0", "spike after a reset")
}

func TestEgressSmallFlowIsNoFinding(t *testing.T) {
	s := newEgressSim(t)
	s.steady(10, 0.01, 5)
	for range 5 {
		s.wantNone(s.send("eth0", 2, 500), "200x of almost nothing")
	}
}

func TestEgressUnreadableIsACheckFinding(t *testing.T) {
	ctx := context.Background()
	r := NewEgressRule()
	for name, scrape := range map[string]func(context.Context) (string, error){
		"scrape": scrapeOf("", errors.New("connection refused")),
		"parse":  scrapeOf("internal error: duplicate sample\n", nil),
	} {
		f := r.Check(ctx, t0, egressNodes("Running"), scrape)
		if len(f) != 1 || f[0].Key != "check:egress" {
			t.Fatalf("%s failure: got %v", name, f)
		}
	}
	// Running, but none of its NICs can be judged: no samples, only virtual ones,
	// or samples without an interface name.
	for _, iface := range []string{"", "lo", "unknown"} {
		s := newEgressSim(t)
		if iface != "" {
			s.bytes[iface], s.pkts[iface] = 1, 1
		}
		s.wantKey(s.check(), "check:egress:s1.net", "interface "+iface)
	}
	// A node that is not Running is the node rule's.
	if f := r.Check(ctx, t0, egressNodes("NotConnected"), scrapeOf("", nil)); len(f) != 0 {
		t.Fatalf("not running: got %v", f)
	}
}

// An open finding must not read as "resolved" because the counters became
// unreadable or were reset.
func TestEgressOpenFindingSurvivesMissingData(t *testing.T) {
	s := newEgressSim(t)
	s.steady(10, 10, 1000)
	s.send("eth0", 100, 1000)
	s.wantKey(s.send("eth0", 100, 1000), "egress:s1.net/eth0", "spike")
	s.now = s.now.Add(egressForget + time.Minute) // however long it lasts
	f := s.rule.Check(context.Background(), s.now, egressNodes("Running"), scrapeOf("", errors.New("down")))
	if got := strings.Join(findingKeys(f), ","); got != "check:egress,egress:s1.net/eth0" {
		t.Fatalf("scrape down: got %s", got)
	}
	s.bytes["eth0"], s.pkts["eth0"] = 0, 0
	s.wantKey(s.check(), "egress:s1.net/eth0", "reset while open")
	s.now = s.now.Add(egressForget + time.Minute)
	f = s.rule.Check(context.Background(), s.now, egressNodes("NotConnected"), scrapeOf("", nil))
	if f := s.wantKey(f, "egress:s1.net/eth0", "node silent for a day"); !strings.Contains(f.Text, "whether it stopped is unknown") {
		t.Fatalf("text %q", f.Text)
	}
	// Without a finding, it is forgotten.
	s = newEgressSim(t)
	s.steady(5, 10, 1000)
	s.now = s.now.Add(egressForget + time.Minute)
	s.wantNone(s.rule.Check(context.Background(), s.now, egressNodes("NotConnected"), scrapeOf("", nil)), "NIC gone")
	if len(s.rule.nics) != 0 {
		t.Fatalf("not forgotten: %v", s.rule.nics)
	}
}

// NICs are judged one by one, and the ones whose traffic is counted again on an
// uplink (or never leaves the host) not at all.
func TestEgressInterfaces(t *testing.T) {
	pod, err := podnet.HostVethName("0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"lo", pod, "veth12ab", "docker0", "br-0123456789ab", "virbr0", "vnet3", "tailscale0"} {
		if !virtualNIC(n) {
			t.Errorf("%s is judged", n)
		}
	}
	for _, n := range []string{"eth0", "enp3s0", "eno1", "wlan0", "bond0", "br0", "br-lan", "vlan10"} {
		if virtualNIC(n) {
			t.Errorf("%s is ignored", n)
		}
	}
	s := newEgressSim(t)
	s.steady(10, 10, 1000)
	s.bytes[pod], s.pkts[pod] = 0, 0
	for range 10 {
		s.send(pod, 1, 10)
	}
	for range 5 {
		s.wantNone(s.send(pod, 900, 90000), "pod veth")
	}
}

// The Monitor scrapes once per pass for both metrics rules and sends the finding.
func TestMonitorPassRunsEgressRule(t *testing.T) {
	sink := &recordSink{}
	m, _ := newTestMonitor(&mockModel{}, nil, sink)
	m.Rules = egressNodes("Running")
	s := newEgressSim(t)
	scrapes := 0
	m.Egress = s.rule
	m.Now = func() time.Time { return s.now }
	m.MetricsScrape = func(context.Context) (string, error) { scrapes++; return s.exposition(), nil }
	for i := range 12 {
		mbps := 10.0
		if i >= 10 {
			mbps = 100
		}
		s.now = s.now.Add(egressStep)
		s.bytes["eth0"] += mbps * 1e6 / 8 * egressStep.Seconds()
		s.pkts["eth0"] += 1000 * egressStep.Seconds()
		_ = m.RunPass(context.Background())
	}
	if scrapes != 12 {
		t.Errorf("%d scrapes in 12 passes", scrapes)
	}
	if len(sink.got) != 1 || !strings.Contains(sink.got[0].Text, "s1.net") || !strings.Contains(sink.got[0].Text, "eth0") {
		t.Fatalf("want one egress notice, got %+v", sink.got)
	}
}

// orderModel records how many notices were out when the model first ran.
type orderModel struct {
	sink *recordSink
	seen []int
}

func (m *orderModel) chat(context.Context, []chatMessage, []toolSpec, deltaFunc) (chatMessage, error) {
	m.seen = append(m.seen, len(m.sink.got))
	return chatMessage{Role: "assistant", Content: "done"}, nil
}

// A flood does not wait for the model, and is told again when it grows.
func TestMonitorSendsEgressBeforeTheModel(t *testing.T) {
	sink := &recordSink{}
	model := &orderModel{sink: sink}
	m, _ := newTestMonitor(model, nil, sink)
	s := newEgressSim(t)
	s.steady(10, 1, 100)
	m.Rules, m.Egress = egressNodes("Running"), s.rule
	m.Now = func() time.Time { return s.now }
	m.MetricsScrape = func(context.Context) (string, error) { return s.exposition(), nil }
	for _, mbps := range []float64{12, 12, 12, 900} {
		s.now = s.now.Add(egressStep)
		s.bytes["eth0"] += mbps * 1e6 / 8 * egressStep.Seconds()
		s.pkts["eth0"] += 100 * egressStep.Seconds()
		if err := m.RunPass(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if fmt.Sprint(model.seen) != "[0 1 1 2]" || len(sink.got) != 2 {
		t.Fatalf("notices out when the model ran: %v, in all %d", model.seen, len(sink.got))
	}
}

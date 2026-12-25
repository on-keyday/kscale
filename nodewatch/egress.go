package nodewatch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/bits"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/on-keyday/kscale/internal/privfile"
	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
)

const (
	egressBytesMetric   = "ksdk_network_interface_tx_bytes_total"
	egressPacketsMetric = "ksdk_network_interface_tx_packets_total"

	// egressForget drops a NIC that has not been reported for this long.
	egressForget = 24 * time.Hour
)

// EgressRule finds a node NIC that sends far more than it normally does. A pass is
// over the line when its rate, in bits or in packets per second, exceeds
//
//   - Ratio times the NIC's own baseline, and at least the Min floor;
//   - while there is no baseline yet, NormalMax alone, so that a flood over it that is
//     already going on when nodewatch first sees the NIC is found too.
//
// Passes over the line within the last egressSpan judged passes open a finding; it
// closes when none of them is. Not safe for concurrent use.
//
// The rate is the mean between two passes. The baseline is an exponential moving
// average of the normal ones only: neither a rate over the line nor one over NormalMax
// is ever learned, so no baseline exceeds NormalMax and no climb, however slow, moves
// the line past Ratio times that. The price: a legitimate new level over the line stays
// a finding. To accept it, raise NormalMax above it and delete the state file while
// nodewatch is stopped, to learn anew.
//
// A mean over a gap (a pass without a reading, or more than two Intervals) is no
// evidence of normal traffic: it hides a flood inside it, and a saturated uplink is what
// makes readings fail. It counts when over the line, and otherwise neither closes a
// finding nor is learned. Nor are counters that did not move at all: an agent that
// cannot read them repeats the old ones.
//
// What it does not find: a burst of a single pass that is at least egressSpan passes
// from the next, and a jump that stays under the line.
type EgressRule struct {
	Ratio        float64 // times the baseline
	MinBps       float64 // floor: bits per second at or below this are normal once there is a baseline
	MinPps       float64 // floor: packets per second, likewise
	NormalMaxBps float64 // the highest bits per second ever taken for normal
	NormalMaxPps float64 // the highest packets per second, likewise
	Passes       int     // how many of the last egressSpan passes open a finding
	Warmup       int     // rates learned before there is a baseline
	Window       time.Duration
	Interval     time.Duration // how often Check is called
	// StatePath, if set, is the file that carries the baselines and the open findings
	// over a restart. Without it both start anew.
	StatePath string

	loaded bool
	nics   map[string]*nicEgress // "<node>/<iface>"
}

// egressSpan is how many judged passes a finding is decided on.
const egressSpan = 4

// NewEgressRule returns the rule with its default thresholds.
func NewEgressRule() *EgressRule {
	return &EgressRule{Ratio: 4, MinBps: 5e6, MinPps: 5000, NormalMaxBps: 10e6, NormalMaxPps: 10000,
		Passes: 2, Warmup: 3, Window: 24 * time.Hour, Interval: 10 * time.Minute}
}

// txCount is one reading of a NIC's cumulative send counters.
type txCount struct{ Bytes, Packets float64 }

// nicEgress is what the rule knows about a NIC; the exported part is the state file's.
type nicEgress struct {
	Last    txCount
	At      time.Time
	Bps     float64   // baseline
	Pps     float64   // baseline
	Learned int       // rates in the baseline
	Recent  uint8     // the last egressSpan judged passes, newest in bit 0: 1 = over the line
	Open    bool      // it is a finding
	Text    string    // the last pass over the line, for the finding
	Level   int       // the highest egressLevel since it opened
	Judged  time.Time // when there last was a rate to judge
	Gap     bool      // a pass since At had no reading
}

// Check judges what scrape (metricsgw's exposition, as for CheckMetrics) reports at
// now. Counters it cannot read are a "check:egress" finding, a Running node without
// any NIC it can judge a "check:egress:<node>" one, and a state file it cannot use a
// "check:egress-state" one. A finding already open stays open while there is no new
// rate to judge it by.
func (r *EgressRule) Check(ctx context.Context, now time.Time, call ToolCaller, scrape func(context.Context) (string, error)) []Finding {
	var out []Finding
	stateErr := r.load()
	nics, err := scrapeEgress(ctx, scrape)
	if err != nil {
		out = append(out, Finding{Key: "check:egress", Text: fmt.Sprintf("check egress failed, node send rates are not being watched: %v", err)})
	} else {
		out = append(out, missingEgress(ctx, call, nics)...)
	}
	for node, ifaces := range nics {
		for iface, c := range ifaces {
			key := node + "/" + iface
			if s := r.nics[key]; s != nil {
				r.observe(s, now, c)
			} else {
				r.nics[key] = &nicEgress{Last: c, At: now}
			}
		}
	}
	for key, s := range r.nics {
		// Only a scrape that worked shows that the NIC is gone, and nothing that a flood
		// ended: its uplink may be too full for the node to be read.
		if err == nil && !s.Open && now.Sub(s.At) > egressForget {
			delete(r.nics, key)
			continue
		}
		node, iface, _ := strings.Cut(key, "/")
		if !s.At.Equal(now) {
			s.Gap = true
			// The whole node missing is missingEgress's, or the node rule's.
			if len(nics[node]) > 0 && (s.Learned > 0 || s.Recent != 0) {
				out = append(out, Finding{Key: "check:egress:" + key,
					Text: fmt.Sprintf("check egress: node %s no longer reports send counters of NIC %s", node, iface)})
			}
		}
		if s.Open {
			text := s.Text
			if !s.Judged.Equal(now) {
				text += "; no rate since " + s.Judged.Format("2006-01-02 15:04") + ", so whether it stopped is unknown"
			}
			out = append(out, Finding{Key: "egress:" + key, Level: s.Level, Text: fmt.Sprintf("egress: node %s NIC %s %s", node, iface, text)})
		}
	}
	if err := r.save(); err != nil {
		stateErr = err
	}
	if stateErr != nil {
		out = append(out, Finding{Key: "check:egress-state", Text: fmt.Sprintf("check egress: baselines and open findings do not survive a restart: %v", stateErr)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

// observe judges the rate since the last reading, and learns it when it is normal.
func (r *EgressRule) observe(s *nicEgress, now time.Time, c txCount) {
	prev, dt := s.Last, now.Sub(s.At)
	gap := s.Gap || dt > 2*r.Interval
	s.Last, s.At, s.Gap = c, now, false
	if dt <= 0 || c.Bytes < prev.Bytes || c.Packets < prev.Packets {
		return // the clock or the counters were set back: no rate to be had
	}
	if c == prev {
		s.Gap = true // what comes next may have been sent before now
		return
	}
	bps := (c.Bytes - prev.Bytes) * 8 / dt.Seconds()
	pps := (c.Packets - prev.Packets) / dt.Seconds()

	lineBps, linePps := r.NormalMaxBps, r.NormalMaxPps
	baseline := "it has no baseline yet"
	if s.Learned >= r.Warmup {
		lineBps, linePps = max(r.MinBps, r.Ratio*s.Bps), max(r.MinPps, r.Ratio*s.Pps)
		baseline = fmt.Sprintf("its baseline is %.1f Mbps / %.0f pps", s.Bps/1e6, s.Pps)
	}
	over := bps > lineBps || pps > linePps
	if gap && !over {
		return
	}
	s.Judged = now
	s.Recent = s.Recent << 1 & (1<<egressSpan - 1)
	if over {
		s.Recent |= 1
		s.Level = max(s.Level, egressLevel(bps, pps))
		s.Text = fmt.Sprintf("sends %.1f Mbps / %.0f pps; %s", bps/1e6, pps, baseline)
	}
	switch {
	case bits.OnesCount8(s.Recent) >= r.Passes:
		s.Open = true
	case s.Recent == 0:
		s.Open, s.Level = false, 0
	}
	if over || bps > r.NormalMaxBps || pps > r.NormalMaxPps {
		return
	}
	s.Learned++
	// A plain mean until there is a Window's worth of rates.
	w := max(1/float64(s.Learned), 1-math.Exp(-dt.Seconds()/r.Window.Seconds()))
	s.Bps += w * (bps - s.Bps)
	s.Pps += w * (pps - s.Pps)
}

// egressLevel grows by one each time a rate quadruples, for the alerter to tell when an
// open finding got worse.
func egressLevel(bps, pps float64) int {
	return int(math.Log(max(1, bps/1e6, pps/1e3)) / math.Log(4))
}

// load reads StatePath, once. A missing file is a first start.
func (r *EgressRule) load() error {
	if r.loaded {
		return nil
	}
	r.loaded, r.nics = true, map[string]*nicEgress{}
	if r.StatePath == "" {
		return nil
	}
	f, err := privfile.Open(r.StatePath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	raw, err := io.ReadAll(f)
	if err != nil {
		return err
	}
	var nics map[string]*nicEgress
	if err := json.Unmarshal(raw, &nics); err != nil {
		return fmt.Errorf("%s: %w", r.StatePath, err)
	}
	for key, s := range nics {
		if s != nil {
			// NormalMax may have been lowered.
			s.Bps, s.Pps = min(s.Bps, r.NormalMaxBps), min(s.Pps, r.NormalMaxPps)
			r.nics[key] = s
		}
	}
	return nil
}

func (r *EgressRule) save() error {
	if r.StatePath == "" {
		return nil
	}
	raw, err := json.Marshal(r.nics)
	if err != nil {
		return err
	}
	return privfile.WriteDurable(r.StatePath, raw, 0o600)
}

// scrapeEgress reads the send counters of every NIC worth judging, by node and
// interface. A NIC with only one of the two counters is left out.
func scrapeEgress(ctx context.Context, scrape func(context.Context) (string, error)) (map[string]map[string]txCount, error) {
	text, err := scrape(ctx)
	if err != nil {
		return nil, err
	}
	p := expfmt.NewTextParser(model.UTF8Validation)
	fams, err := p.TextToMetricFamilies(strings.NewReader(text))
	if err != nil {
		return nil, err
	}
	type nic struct{ node, iface string }
	read := func(name string) map[nic]float64 {
		out := map[nic]float64{}
		for _, m := range fams[name].GetMetric() {
			n := nic{labelValue(m, "instance"), labelValue(m, "interface")}
			// "unknown" is the agent's label for a counter it has no name for.
			if n.node == "" || n.iface == "" || n.iface == "unknown" || virtualNIC(n.iface) {
				continue
			}
			if m.Counter != nil {
				out[n] = m.Counter.GetValue()
			} else if m.Untyped != nil {
				out[n] = m.Untyped.GetValue()
			}
		}
		return out
	}
	packets := read(egressPacketsMetric)
	nics := map[string]map[string]txCount{}
	for n, b := range read(egressBytesMetric) {
		pk, ok := packets[n]
		if !ok {
			continue
		}
		if nics[n.node] == nil {
			nics[n.node] = map[string]txCount{}
		}
		nics[n.node][n.iface] = txCount{Bytes: b, Packets: pk}
	}
	return nics, nil
}

func labelValue(m *dto.Metric, name string) string {
	for _, l := range m.GetLabel() {
		if l.GetName() == name {
			return l.GetValue()
		}
	}
	return ""
}

// missingEgress reports the Running nodes that have no NIC in nics.
func missingEgress(ctx context.Context, call ToolCaller, nics map[string]map[string]txCount) []Finding {
	raw, err := call(ctx, "node_list")
	if err != nil {
		return nil // CheckRules reports check:node_list
	}
	var nodes struct {
		Items []struct {
			CommonName string `json:"common_name"`
			AppStatus  string `json:"app_status"`
		} `json:"items"`
	}
	if json.Unmarshal([]byte(raw), &nodes) != nil {
		return nil
	}
	var out []Finding
	for _, n := range nodes.Items {
		if n.AppStatus == "Running" && len(nics[n.CommonName]) == 0 {
			out = append(out, Finding{Key: "check:egress:" + n.CommonName, Node: n.CommonName,
				Text: fmt.Sprintf("check egress: node %s is Running but reports no send counters of an uplink NIC", n.CommonName)})
		}
	}
	return out
}

// virtualNICs are the interfaces the rule skips: loopback; the host end of pods',
// containers' and VMs' links and the bridges between them (what the HOST sends there
// goes INTO the workload); and tunnels, whose packets are sent again, wrapped, by an
// uplink. The exposition has only names to go by, so this lists what is known to be
// virtual: an unknown name is judged, which at worst reports a flood once more. (A host
// that runs several agents reports a flood once per agent anyway: each is a node of
// its own here, and exports the same host counters.)
var virtualNICs = regexp.MustCompile(`^(` + strings.Join([]string{
	`lo`,
	`ksc[0-9a-f]{12}`, // podnet.HostVethName
	`veth.*`, `docker\d+`, `br-[0-9a-f]{12}`, `virbr\d.*`, `vnet\d+`,
	`cni\d+`, `cali.*`, `cilium_.*`, `lxc.*`, `flannel.*`,
	`tailscale\d+`, `wg\d+`, `tun\d+`, `tap.*`, `dummy\d+`, `ifb\d+`,
}, "|") + `)$`)

func virtualNIC(name string) bool { return virtualNICs.MatchString(name) }

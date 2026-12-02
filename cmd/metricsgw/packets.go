package main

import (
	"context"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/on-keyday/kscale/popcache/reqlog"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
)

// The packet log (kscale/notes/ai/2026_12_03_request_log.md): every interval,
// metricsgw reads each l4lb node's per-source packet counters (the XDP
// src_ip_counters_map, cumulative since the program loaded) and writes what each
// public source sent since the previous interval to the request log database.
// The l4lb itself is not touched: no credentials or shipping on the node that
// carries every VIP packet. A failed write is not lost — the next interval's
// delta still counts from the last stored one.

const (
	srcIPMetric    = "ksdk_l4lb_ebpf_src_ip_map"
	srcIPSynMetric = "ksdk_l4lb_ebpf_src_ip_syn_map"
)

// openPorts is the protocol/port set open_port lets through to the VIP, keyed
// "tcp/8889"; ICMP is "icmp" whatever the port.
type openPorts map[string]bool

func openPortSet(entries []string) openPorts {
	set := openPorts{}
	for _, e := range entries {
		e, _, _ = strings.Cut(strings.TrimSpace(e), "@")
		proto, port, ok := strings.Cut(e, ":")
		if !ok {
			continue
		}
		proto = strings.ToLower(proto)
		if proto == "icmp" {
			set["icmp"] = true
			continue
		}
		if _, err := strconv.ParseUint(port, 10, 16); err == nil {
			set[proto+"/"+port] = true
		}
	}
	return set
}

func (s openPorts) has(proto string, port int) bool {
	proto = strings.ToLower(proto)
	if proto == "icmp" {
		return s["icmp"]
	}
	return s[proto+"/"+strconv.Itoa(port)]
}

func (g *gateway) packetLoop(ctx context.Context, ins *reqlog.PgInserter, every time.Duration) {
	samplers := map[string]*reqlog.PacketSampler{}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		g.samplePackets(ctx, ins, samplers)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (g *gateway) samplePackets(ctx context.Context, ins *reqlog.PgInserter, samplers map[string]*reqlog.PacketSampler) {
	stats, nodes, err := g.clients()
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	nl, err := nodes.List(ctx, &pbaccess.ResourceDataplaneNodeActionListArgsDTO{})
	if err != nil {
		g.logger.Warn("metricsgw: packet log: node list", "error", err)
		return
	}
	// Which packets were aimed at the edge: the open_port set, re-read every round;
	// the last one read stands in when the read fails.
	if ops := g.openPortClient(); ops != nil {
		if l, err := ops.List(ctx, &pbaccess.ResourceOpenPortActionListArgsDTO{}); err != nil {
			g.logger.Warn("metricsgw: packet log: open_port list", "error", err)
		} else {
			var entries []string
			for _, it := range l.Items {
				if it != nil {
					entries = append(entries, it.Ports...)
				}
			}
			g.lastOpenPorts = openPortSet(entries)
		}
	}
	for _, n := range nl.Items {
		if n == nil || n.DpType != "l4lb" {
			continue
		}
		resp, err := stats.ScrapeMetrics(ctx, &pbaccess.ResourceStatsActionScrapeMetricsArgsDTO{CommonName: n.CommonName})
		if err != nil {
			g.logger.Warn("metricsgw: packet log: scrape", "node", n.CommonName, "error", err)
			continue
		}
		counts, syn, err := parsePacketCounts(resp.Metrics)
		if err != nil {
			g.logger.Warn("metricsgw: packet log: parse", "node", n.CommonName, "error", err)
			continue
		}
		s := samplers[n.CommonName]
		if s == nil {
			s = reqlog.NewPacketSampler(nodeName(n.CommonName))
			samplers[n.CommonName] = s
		}
		recs, commit := s.Deltas(time.Now(), counts, syn)
		if g.lastOpenPorts != nil {
			for i := range recs {
				open := g.lastOpenPorts.has(recs[i].Packets.Protocol, recs[i].Packets.Port)
				recs[i].Packets.OpenPort = &open
			}
		}
		if len(recs) > 0 {
			if err := ins.Insert(ctx, recs); err != nil {
				g.logger.Warn("metricsgw: packet log: not stored; the next interval counts it", "node", n.CommonName, "records", len(recs), "error", err)
				continue
			}
		}
		commit()
		if len(recs) > 0 {
			g.logger.Debug("metricsgw: packet log stored", "node", n.CommonName, "records", len(recs))
		}
	}
}

// parsePacketCounts reads the per-source packet counters and pure SYN counters
// out of a node's exposition. syn is nil when the node exports no SYN series
// (its XDP object predates the SYN counter).
func parsePacketCounts(text string) (packets, syn reqlog.PacketCounts, err error) {
	p := expfmt.NewTextParser(model.UTF8Validation)
	fams, err := p.TextToMetricFamilies(strings.NewReader(text))
	if err != nil {
		return nil, nil, err
	}
	packets = srcIPCounts(fams[srcIPMetric])
	if f := fams[srcIPSynMetric]; f != nil {
		syn = srcIPCounts(f)
	}
	return packets, syn, nil
}

func srcIPCounts(f *dto.MetricFamily) reqlog.PacketCounts {
	out := reqlog.PacketCounts{}
	if f == nil {
		return out
	}
	for _, m := range f.GetMetric() {
		var src, proto, port string
		for _, l := range m.GetLabel() {
			switch l.GetName() {
			case "src_ip":
				src = l.GetValue()
			case "protocol":
				proto = l.GetValue()
			case "port":
				port = l.GetValue()
			}
		}
		ip, err := netip.ParseAddr(src)
		if err != nil {
			continue
		}
		pn, err := strconv.ParseUint(port, 10, 16)
		if err != nil {
			continue
		}
		v := m.GetCounter().GetValue()
		if v < 0 {
			continue
		}
		if out[ip] == nil {
			out[ip] = map[string]map[uint16]uint64{}
		}
		if out[ip][proto] == nil {
			out[ip][proto] = map[uint16]uint64{}
		}
		out[ip][proto][uint16(pn)] += uint64(v)
	}
	return out
}

// nodeName is a node's short name: the first label of its common name.
func nodeName(cn string) string {
	name, _, _ := strings.Cut(cn, ".")
	return name
}

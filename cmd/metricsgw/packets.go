package main

import (
	"context"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/on-keyday/kscale/popcache/reqlog"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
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

const srcIPMetric = "ksdk_l4lb_ebpf_src_ip_map"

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
	for _, n := range nl.Items {
		if n == nil || n.DpType != "l4lb" {
			continue
		}
		resp, err := stats.ScrapeMetrics(ctx, &pbaccess.ResourceStatsActionScrapeMetricsArgsDTO{CommonName: n.CommonName})
		if err != nil {
			g.logger.Warn("metricsgw: packet log: scrape", "node", n.CommonName, "error", err)
			continue
		}
		counts, err := parsePacketCounts(resp.Metrics)
		if err != nil {
			g.logger.Warn("metricsgw: packet log: parse", "node", n.CommonName, "error", err)
			continue
		}
		s := samplers[n.CommonName]
		if s == nil {
			s = reqlog.NewPacketSampler(nodeName(n.CommonName))
			samplers[n.CommonName] = s
		}
		recs, commit := s.Deltas(time.Now(), counts)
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

// parsePacketCounts reads the per-source counters out of a node's exposition.
func parsePacketCounts(text string) (reqlog.PacketCounts, error) {
	p := expfmt.NewTextParser(model.UTF8Validation)
	fams, err := p.TextToMetricFamilies(strings.NewReader(text))
	if err != nil {
		return nil, err
	}
	out := reqlog.PacketCounts{}
	f := fams[srcIPMetric]
	if f == nil {
		return out, nil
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
	return out, nil
}

// nodeName is a node's short name: the first label of its common name.
func nodeName(cn string) string {
	name, _, _ := strings.Cut(cn, ".")
	return name
}

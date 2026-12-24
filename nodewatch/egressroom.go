package nodewatch

import (
	"fmt"

	dto "github.com/prometheus/client_model/go"
)

// How full a node's egress session table (workload/netdp) may be: from
// egressRoomFull on it is a finding, worse from egressRoomWorse on. What was told
// is over only below egressRoomClear, and that it got worse below egressRoomWorseClear.
const (
	egressRoomFull       = 0.8
	egressRoomClear      = 0.7
	egressRoomWorse      = 0.95
	egressRoomWorseClear = 0.9
)

// egressRooms are what new egress sessions of the containers can run out of: the
// metric with what is used, and, with "_capacity" after its name, how much there is.
var egressRooms = []struct{ metric, key, what, effect string }{
	{"ksdk_workload_netdp_egress_sessions", "sessions", "of the node's egress session table are in use", "when it is full, containers can open no new connection to the outside"},
	{"ksdk_workload_netdp_egress_shared", "shared", "of the part of the egress session table for all containers are in use", "when it is full, a container can open no more sessions than its own share"},
	{"ksdk_workload_netdp_egress_remote_ports", "ports", "of the SNAT source ports for all containers toward one remote endpoint are in use", "when none is free, a container can open no more connections to that endpoint than it has ports of its own"},
}

// egressRoom reports the nodes where one of egressRooms is nearly used up, and those
// whose own sockets can get the containers' SNAT ports. A node
// that does not report them (another role, an older agent) is no finding.
func egressRoom(fams map[string]*dto.MetricFamily) []Finding {
	var out []Finding
	for _, r := range egressRooms {
		capacity := gaugeByInstance(fams[r.metric+"_capacity"])
		for node, used := range gaugeByInstance(fams[r.metric]) {
			c := capacity[node]
			if c <= 0 || used/c < egressRoomClear {
				continue
			}
			f := Finding{Key: "egress_room:" + node + ":" + r.key, Settling: used/c < egressRoomFull,
				Text: fmt.Sprintf("node %s: %.0f of %.0f (%.0f%%) %s; %s (docs/egress-sessions.md)", node, used, c, 100*used/c, r.what, r.effect)}
			if used/c >= egressRoomWorse {
				f.Level = 1
			}
			if used/c >= egressRoomWorseClear {
				f.KeepLevel = 1
			} else {
				f.LevelFell = true
			}
			out = append(out, f)
		}
	}
	for node, n := range gaugeByInstance(fams["ksdk_workload_netdp_egress_ports_unreserved"]) {
		if n > 0 {
			out = append(out, Finding{Key: "egress_ports:" + node,
				Text: fmt.Sprintf("node %s: the kernel may give %.0f of the containers' SNAT source ports to the node's own sockets, and the agent could not reserve them; a reply to such a socket can end up in a container (docs/egress-sessions.md)", node, n)})
		}
	}
	return out
}

// gaugeByInstance is the values of a gauge by their instance label.
func gaugeByInstance(f *dto.MetricFamily) map[string]float64 {
	out := map[string]float64{}
	for _, m := range f.GetMetric() {
		for _, l := range m.GetLabel() {
			if l.GetName() == "instance" {
				out[l.GetValue()] = m.GetGauge().GetValue()
			}
		}
	}
	return out
}

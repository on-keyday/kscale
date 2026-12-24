package main

import (
	"fmt"
	"log/slog"
	"net/netip"
	"sync"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/vishvananda/netlink"

	"github.com/on-keyday/kscale/workload"
	"github.com/on-keyday/kscale/workload/localport"
)

// localTargets picks the endpoints whose local_ports may be published: only a
// pod the datapath already fences (ready returns nil) gets a host route and a
// relay. The rest are reported by name, not published (fail closed). Endpoints
// without local_ports are neither.
func localTargets(eps []workload.Endpoint, ready func(sandboxID string) error) (targets []localport.Target, failing map[string]workload.Problem) {
	failing = map[string]workload.Problem{}
	for _, ep := range eps {
		if len(ep.LocalPorts) == 0 {
			continue
		}
		if err := ready(ep.SandboxID); err != nil {
			failing[ep.Name] = workload.Problem{Reason: workload.ReasonPodNotFenced, Message: "local_ports not published: " + err.Error()}
			continue
		}
		targets = append(targets, localport.Target{Name: ep.Name, PodIP: ep.PodIP, Ports: ep.LocalPorts})
	}
	return targets, failing
}

// skipEndpointSync is true when the engine could not read the runtime at all:
// pushing that as "no endpoints" would unpublish every local port (and, before
// the veth-based fence, unfence every pod) until the next converge.
func skipEndpointSync(eps []workload.Endpoint, err error) bool {
	return err != nil && len(eps) == 0
}

// localSync keeps the host routes and the loopback relay in step with the
// fenced endpoints. Called from endpointSync.run, after the datapath sync.
// Routes are reconciled from the kernel (tagged localport.RouteProtocol), not
// from memory, so a restarted agent prunes what the last run left.
type localSync struct {
	// mu: the agent's stop does not wait for a running sync, which must not put a
	// route back after close removed them.
	mu     sync.Mutex
	closed bool

	relay  *localport.Manager
	logger *slog.Logger
	last   string
	// The host's routes; a test replaces them.
	ensureRoute func(podIP netip.Addr, sandboxID string) error
	pruneRoutes func(keep map[netip.Addr]bool) error
}

func newLocalSync(logger *slog.Logger) *localSync {
	return &localSync{relay: localport.New(logger), logger: logger,
		ensureRoute: localport.EnsureHostRoute, pruneRoutes: localport.PruneHostRoutes}
}

// run returns, by container name, why local_ports are not published
// (workload.Engine.ReportLocalPorts).
func (l *localSync) run(eps []workload.Endpoint, ready func(sandboxID string) error) map[string]workload.Problem {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	targets, failing := localTargets(eps, ready)
	for name, p := range failing {
		l.logger.Warn("localport: not published", "container", name, "error", p.Message)
	}
	sandboxOf := map[string]string{} // endpoint name -> sandbox ID
	for _, ep := range eps {
		sandboxOf[ep.Name] = ep.SandboxID
	}
	keep := map[netip.Addr]bool{}
	routed := make([]localport.Target, 0, len(targets))
	for _, t := range targets {
		if err := l.ensureRoute(t.PodIP, sandboxOf[t.Name]); err != nil {
			l.logger.Warn("localport: host route", "container", t.Name, "error", err)
			failing[t.Name] = workload.Problem{Reason: workload.ReasonHostRouteFailed, Message: "local_ports not published: host route: " + err.Error()}
			continue
		}
		keep[t.PodIP] = true
		routed = append(routed, t)
	}
	if err := l.pruneRoutes(keep); err != nil {
		l.logger.Warn("localport: prune host routes", "error", err)
	}
	for _, e := range l.relay.Set(routed) {
		l.logger.Warn("localport: relay", "error", e)
		p, more := failing[e.Name]
		if more {
			p.Message += "; " + e.Err.Error()
		} else {
			p = workload.Problem{Reason: e.Reason, Message: "local port not published: " + e.Err.Error()}
		}
		failing[e.Name] = p
	}
	if cur := fmt.Sprint(l.relay.Listening()); cur != l.last {
		l.logger.Info("localport: published ports", "ports", l.relay.Listening())
		l.last = cur
	}
	return failing
}

// close stops the relay and removes the host routes: unless it is pinned, the egress
// fence (tcx links) goes away with the agent, and a route without the fence would let
// the pod reach the node.
func (l *localSync) close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	_ = l.relay.Close()
	if err := l.pruneRoutes(nil); err != nil {
		l.logger.Warn("localport: remove host routes", "error", err)
	}
}

var localPortRefusedDesc = prometheus.NewDesc("ksdk_workload_local_port_refused_total", "Connections to local_ports that were closed without reaching the pod. not_allowed: the port has uid= and the caller has another uid; unidentified: it has uid= and the node could not tell whose the connection is (the caller had closed it already, for one); too_many: the port relays as many as it may already.", []string{"reason"}, nil)

// Describe implements prometheus.Collector.
func (l *localSync) Describe(ch chan<- *prometheus.Desc) { ch <- localPortRefusedDesc }

// Collect implements prometheus.Collector.
func (l *localSync) Collect(ch chan<- prometheus.Metric) {
	notAllowed, unidentified, tooMany := l.relay.Refused()
	ch <- prometheus.MustNewConstMetric(localPortRefusedDesc, prometheus.CounterValue, float64(notAllowed), "not_allowed")
	ch <- prometheus.MustNewConstMetric(localPortRefusedDesc, prometheus.CounterValue, float64(unidentified), "unidentified")
	ch <- prometheus.MustNewConstMetric(localPortRefusedDesc, prometheus.CounterValue, float64(tooMany), "too_many")
}

var _ prometheus.Collector = (*localSync)(nil)

// nodeIPv4Addrs lists the node's own IPv4 addresses (every interface, loopback
// and VIPs included): the only destinations a local_ports reply may have.
func nodeIPv4Addrs() ([]netip.Addr, error) {
	list, err := netlink.AddrList(nil, netlink.FAMILY_V4)
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(list))
	for _, a := range list {
		if ip, ok := netip.AddrFromSlice(a.IP.To4()); ok {
			out = append(out, ip)
		}
	}
	return out, nil
}

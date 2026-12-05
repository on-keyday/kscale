package main

import (
	"fmt"
	"log/slog"
	"net/netip"

	"github.com/on-keyday/kscale/workload"
	"github.com/on-keyday/kscale/workload/localport"
)

// localTargets picks the endpoints whose local_ports may be published: only a
// pod the datapath already fences (ready returns nil) gets a host route and a
// relay. The rest are reported, not published (fail closed). Endpoints without
// local_ports are neither.
func localTargets(eps []workload.Endpoint, ready func(sandboxID string) error) (targets []localport.Target, skipped []error) {
	for _, ep := range eps {
		if len(ep.LocalPorts) == 0 {
			continue
		}
		if err := ready(ep.SandboxID); err != nil {
			skipped = append(skipped, fmt.Errorf("%s: local_ports not published: %w", ep.Name, err))
			continue
		}
		targets = append(targets, localport.Target{Name: ep.Name, PodIP: ep.PodIP, Ports: ep.LocalPorts})
	}
	return targets, skipped
}

// localSync keeps the host routes and the loopback relay in step with the
// fenced endpoints. Called from endpointSync.run, after the datapath sync.
type localSync struct {
	relay  *localport.Manager
	logger *slog.Logger
	routes map[string]netip.Addr // sandbox ID -> pod IP we routed to
	stale  map[string]netip.Addr // routes whose removal failed; retried every sync
	last   string
}

func newLocalSync(logger *slog.Logger) *localSync {
	return &localSync{relay: localport.New(logger), logger: logger, routes: map[string]netip.Addr{}, stale: map[string]netip.Addr{}}
}

func (l *localSync) run(eps []workload.Endpoint, ready func(sandboxID string) error) {
	targets, skipped := localTargets(eps, ready)
	for _, err := range skipped {
		l.logger.Warn("localport: not published", "error", err)
	}
	sandboxOf := map[string]string{} // target name -> sandbox ID
	for _, ep := range eps {
		sandboxOf[ep.Name] = ep.SandboxID
	}
	want := map[string]netip.Addr{}
	routed := targets[:0]
	for _, t := range targets {
		sb := sandboxOf[t.Name]
		if err := localport.EnsureHostRoute(t.PodIP, sb); err != nil {
			l.logger.Warn("localport: host route", "container", t.Name, "error", err)
			continue
		}
		want[sb] = t.PodIP
		routed = append(routed, t)
	}
	for sb, ip := range l.routes {
		if _, ok := want[sb]; !ok {
			l.stale[sb] = ip
		}
	}
	for sb, ip := range l.stale {
		if _, ok := want[sb]; ok {
			delete(l.stale, sb) // routed again (EnsureHostRoute replaced it)
			continue
		}
		if err := localport.RemoveHostRoute(ip, sb); err != nil {
			l.logger.Warn("localport: remove host route", "pod_ip", ip.String(), "error", err)
			continue // retried on the next sync
		}
		delete(l.stale, sb)
	}
	l.routes = want
	if err := l.relay.Set(routed); err != nil {
		l.logger.Warn("localport: relay", "error", err)
	}
	if cur := fmt.Sprint(l.relay.Listening()); cur != l.last {
		l.logger.Info("localport: published ports", "ports", l.relay.Listening())
		l.last = cur
	}
}

func (l *localSync) close() { _ = l.relay.Close() }

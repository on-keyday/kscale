package main

import (
	"errors"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/on-keyday/kscale/workload"
)

func TestLocalTargetsFailClosed(t *testing.T) {
	ready := netip.MustParseAddr("10.200.0.2")
	eps := []workload.Endpoint{
		{Name: "ready", SandboxID: "sb-ready", PodIP: ready, LocalPorts: []workload.LocalPort{{HostPort: 8090, ContainerPort: 8080, Callers: []uint32{1000}}}},
		{Name: "unfenced", SandboxID: "sb-unfenced", PodIP: netip.MustParseAddr("10.200.0.3"), LocalPorts: []workload.LocalPort{{HostPort: 8091, ContainerPort: 8080}}},
		{Name: "vip-only", SandboxID: "sb-vip", PodIP: netip.MustParseAddr("10.200.0.4"), Ports: []workload.Port{{Proto: "tcp", Port: 80}}},
	}
	isReady := func(sb string) error {
		if sb == "sb-ready" {
			return nil
		}
		return errors.New("egress not attached")
	}
	targets, failing := localTargets(eps, isReady)
	if len(targets) != 1 || targets[0].Name != "ready" || targets[0].PodIP != ready ||
		!reflect.DeepEqual(targets[0].Ports, eps[0].LocalPorts) {
		t.Fatalf("targets %+v, want only the fenced endpoint", targets)
	}
	if p := failing["unfenced"]; len(failing) != 1 || p.Reason != workload.ReasonPodNotFenced || !strings.Contains(p.Message, "egress not attached") {
		t.Fatalf("failing %v, want the unfenced endpoint only (vip-only has no local ports)", failing)
	}
}

func TestEndpointSyncSkipsWhenEndpointsFail(t *testing.T) {
	if !skipEndpointSync(nil, errors.New("list sandboxes: unavailable")) {
		t.Error("a failed sandbox list must not be pushed as 'no endpoints'")
	}
	if skipEndpointSync(nil, nil) {
		t.Error("an empty, successful read is a real 'no endpoints'")
	}
	eps := []workload.Endpoint{{Name: "a"}}
	if skipEndpointSync(eps, errors.New("sandbox status \"b\": timeout")) {
		t.Error("a partial read still syncs what it got (the fence follows the veths)")
	}
}

func TestLocalPortRefusedMetric(t *testing.T) {
	l := newLocalSync(slog.New(slog.DiscardHandler))
	reg := prometheus.NewRegistry()
	reg.MustRegister(l)
	fams, err := reg.Gather()
	if err != nil || len(fams) != 1 || fams[0].GetName() != "ksdk_workload_local_port_refused_total" || len(fams[0].Metric) != 3 {
		t.Fatalf("%v, %v, want the three reasons, at 0 too", fams, err)
	}
	if got := (&workloadHooks{local: l}).MetricsCollectors(); len(got) != 1 {
		t.Fatalf("collectors %v, want the relay's", got)
	}
}

// A pod that the datapath does not hold ready (its gate is missing, say) has neither a
// route nor a relay, and a sync that comes after close brings nothing back.
func TestLocalSyncRoutes(t *testing.T) {
	l := newLocalSync(slog.New(slog.DiscardHandler))
	defer l.close()
	routes := map[netip.Addr]bool{}
	l.ensureRoute = func(ip netip.Addr, _ string) error {
		routes[ip] = true
		return nil
	}
	l.pruneRoutes = func(keep map[netip.Addr]bool) error {
		maps.DeleteFunc(routes, func(ip netip.Addr, _ bool) bool { return !keep[ip] })
		return nil
	}
	ep := func(name, ip string, callers ...uint32) workload.Endpoint {
		return workload.Endpoint{Name: name, SandboxID: "sb-" + name, PodIP: netip.MustParseAddr(ip),
			LocalPorts: []workload.LocalPort{{HostPort: freeLoopbackPort(t), ContainerPort: 80, Callers: callers}}}
	}
	eps := []workload.Endpoint{ep("open", "203.0.113.1"), ep("some", "203.0.113.2", 1000)}
	var gateErr error
	ready := func(sandbox string) error {
		if sandbox == "sb-some" {
			return gateErr
		}
		return nil
	}
	if failing := l.run(eps, ready); len(failing) != 0 || len(l.relay.Listening()) != 2 || len(routes) != 2 {
		t.Fatalf("failing %v, listening %v, routes %v", failing, l.relay.Listening(), routes)
	}
	gateErr = errors.New("no gate")
	failing := l.run(eps, ready)
	if p := failing["some"]; len(failing) != 1 || p.Reason != workload.ReasonPodNotFenced || !strings.Contains(p.Message, "no gate") {
		t.Fatalf("failing %v, want some's", failing)
	}
	if got := l.relay.Listening(); len(got) != 1 || !strings.Contains(got[0], "->203.0.113.1:80") || len(routes) != 1 || !routes[eps[0].PodIP] {
		t.Fatalf("listening %v, routes %v, want the open port alone", got, routes)
	}
	l.close()
	if l.run(eps, ready); len(l.relay.Listening()) != 0 || len(routes) != 0 {
		t.Fatalf("listening %v, routes %v after close", l.relay.Listening(), routes)
	}
}

func freeLoopbackPort(t *testing.T) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return uint16(ln.Addr().(*net.TCPAddr).Port)
}

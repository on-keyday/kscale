package main

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/on-keyday/kscale/workload"
)

func TestLocalTargetsFailClosed(t *testing.T) {
	ready := netip.MustParseAddr("10.200.0.2")
	eps := []workload.Endpoint{
		{Name: "ready", SandboxID: "sb-ready", PodIP: ready, LocalPorts: []workload.LocalPort{{HostPort: 8090, ContainerPort: 8080}}},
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
		len(targets[0].Ports) != 1 || targets[0].Ports[0] != (workload.LocalPort{HostPort: 8090, ContainerPort: 8080}) {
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

package workload

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

func TestParseEgress(t *testing.T) {
	got, err := ParseEgress([]string{"tcp:203.0.113.0/24:443", "udp:198.51.100.53:53", "tcp:0.0.0.0/0", "tcp:192.168.10.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	want := []EgressRule{
		{Proto: "tcp", Prefix: netip.MustParsePrefix("203.0.113.0/24"), Port: 443},
		{Proto: "udp", Prefix: netip.MustParsePrefix("198.51.100.53/32"), Port: 53},
		{Proto: "tcp", Prefix: netip.MustParsePrefix("0.0.0.0/0")},
		{Proto: "tcp", Prefix: netip.MustParsePrefix("192.168.10.0/24")},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if s := got[0].String(); s != "tcp:203.0.113.0/24:443" {
		t.Errorf("String() = %q", s)
	}
	if s := got[2].String(); s != "tcp:0.0.0.0/0" {
		t.Errorf("String() = %q", s)
	}
}

func TestParseEgressRejects(t *testing.T) {
	for _, s := range []string{
		"icmp:203.0.113.0/24",      // proto
		"tcp",                      // no destination
		"tcp:203.0.113.0/24:443:1", // too many parts
		"tcp:2001:db8::/32",        // IPv6 (also splits wrong)
		"tcp:[2001:db8::1]:443",    // IPv6
		"tcp:example.com:443",      // names are not resolved
		"tcp:203.0.113.1/24:443",   // host bits
		"tcp:203.0.113.0/24:0",     // port 0
		"tcp:203.0.113.0/24:65536", // port range
		"udp:127.0.0.1:53",         // hard range
		"tcp:169.254.169.254:80",   // hard range
		"udp:224.0.0.0/4",          // hard range
		"tcp:0.0.0.0/8",            // hard range
	} {
		if _, err := ParseEgress([]string{s}); err == nil {
			t.Errorf("%q: accepted", s)
		}
	}
	many := make([]string, MaxEgressRules+1)
	for i := range many {
		many[i] = fmt.Sprintf("tcp:203.0.113.%d:443", i%256)
	}
	if _, err := ParseEgress(many); err == nil || !strings.Contains(err.Error(), "at most") {
		t.Errorf("%d rules: %v, want a limit error", len(many), err)
	}
}

func TestValidateEgressNeedsPodNetwork(t *testing.T) {
	s := Spec{Name: "a", Image: "img", Egress: []string{"tcp:203.0.113.0/24:443"}}
	if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "egress needs network") {
		t.Fatalf("host network: %v, want a network error", err)
	}
	s.Network = NetworkPod
	if err := s.Validate(); err != nil {
		t.Fatalf("pod network: %v", err)
	}
	s.Egress = []string{"tcp:127.0.0.1:80"}
	if err := s.Validate(); err == nil {
		t.Fatal("hard range accepted by Validate")
	}
}

// Egress is not in the spec hash: changing it must not recreate the container.
func TestEgressNotInSpecHash(t *testing.T) {
	a := Spec{Name: "a", Image: "img", Network: NetworkPod}
	b := a
	b.Egress = []string{"tcp:203.0.113.0/24:443"}
	if specHash(a) != specHash(b) {
		t.Fatal("egress changed the spec hash")
	}
}

func TestEndpointsCarryEgress(t *testing.T) {
	f := newFake()
	e := NewEngine(f, nil)
	ctx := context.Background()
	pod := Spec{Name: "runner", Image: "a:1", Network: NetworkPod, Egress: []string{"tcp:203.0.113.0/24:443"}}
	if err := applySettled(ctx, e, []Spec{pod}); err != nil {
		t.Fatal(err)
	}
	eps, err := e.Endpoints(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := EgressRule{Proto: "tcp", Prefix: netip.MustParsePrefix("203.0.113.0/24"), Port: 443}
	if len(eps) != 1 || len(eps[0].Egress) != 1 || eps[0].Egress[0] != want {
		t.Fatalf("endpoints %+v, want runner with egress %v", eps, want)
	}
}

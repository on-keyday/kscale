package workload

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/workload/podnet"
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
		"tcp:example.com:443",      // a name without a dns: server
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

func TestParseEgressIPv6(t *testing.T) {
	in := []string{"tcp:[2001:db8::/32]:443", "udp:[2001:db8::1]", "tcp:[::/0]:443", "tcp:[fd00:1::/64]"}
	got, err := ParseEgress(in)
	if err != nil {
		t.Fatal(err)
	}
	if want := "[tcp:[2001:db8::/32]:443 udp:[2001:db8::1/128] tcp:[::/0]:443 tcp:[fd00:1::/64]]"; fmt.Sprint(got) != want {
		t.Fatalf("got %v, want %s", got, want)
	}
	for i, r := range got {
		if again, err := ParseEgress([]string{r.String()}); err != nil || again[0] != got[i] || !r.IsIPv6() {
			t.Errorf("%v: round trip %v, %v", r, again, err)
		}
	}
	for s, want := range map[string]string{
		"tcp:2001:db8::/32":              "brackets",
		"tcp:2001:db8::1":                "brackets",
		"tcp:[2001:db8::1":               "want proto:[",
		"tcp:[2001:db8::1]443":           "want proto:[",
		"tcp:[2001:db8::1]:":             "port",
		"tcp:[2001:db8::1]:0":            "port",
		"tcp:[2001:db8::1]:443:1":        "port",
		"tcp:[2001:db8::1/64]:443":       "host bits",
		"tcp:[2001:db8:1::1%eth0]:443":   "in the brackets",
		"tcp:[203.0.113.7]:443":          "in the brackets",
		"tcp:[203.0.113.0/24]:443":       "in the brackets",
		"tcp:[example.com]:443":          "in the brackets",
		"icmp:[2001:db8::1]":             "only tcp",
		"dns:[2001:db8::53]":             "dns:<IPv4 address>",
		"tcp:[::1]:443":                  "never reachable",
		"tcp:[::ffff:203.0.113.7]:443":   "never reachable",
		"tcp:[64:ff9b::203.0.113.7]:443": "never reachable",
		"tcp:[2002:cb00:7107::/48]:443":  "never reachable",
		"tcp:[fe80::1]:443":              "never reachable",
		"udp:[ff02::fb]:5353":            "never reachable",
		"tcp:[fd29:f031:e77e::/96]":      "never reachable",
	} {
		if got, err := ParseEgress([]string{s}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, %v; want an error with %q", s, got, err, want)
		}
	}
	// The pods' addresses are in the hard range.
	if pod := podnet.PodIPv6(netip.MustParseAddr("10.200.0.2")); (EgressRule{Prefix: netip.MustParsePrefix("::/0")}).reaches(pod) {
		t.Errorf("a rule reaches the pod address %v", pod)
	}
	others, ipv6 := SplitEgressIPv6([]string{"tcp:[2001:db8::1]:443", "dns:198.51.100.53", "tcp:[bad", "tcp:api.example.com", "udp:[::/0]"})
	if fmt.Sprint(others, ipv6) != "[dns:198.51.100.53 tcp:[bad tcp:api.example.com] [tcp:[2001:db8::1]:443 udp:[::/0]]" {
		t.Errorf("split: %v, %v", others, ipv6)
	}
}

func TestParseEgressNames(t *testing.T) {
	got, err := ParseEgress([]string{"dns:198.51.100.53", "tcp:API.Example.com:443", "udp:*.example.com", "dns:192.168.10.1", "tcp:_x.a-b.example:80"})
	if err != nil {
		t.Fatal(err)
	}
	want := "[dns:198.51.100.53 tcp:api.example.com:443 udp:*.example.com dns:192.168.10.1 tcp:_x.a-b.example:80]"
	if fmt.Sprint(got) != want {
		t.Fatalf("got %v, want %s", got, want)
	}
	if got[0].Port != 53 || got[0].Prefix != netip.MustParsePrefix("198.51.100.53/32") || got[1].Name != "api.example.com" || got[1].Prefix.IsValid() {
		t.Fatalf("got %+v", got)
	}
	// Reparsing what String gives must give the same rules.
	var again []string
	for _, r := range got {
		again = append(again, r.String())
	}
	if g2, err := ParseEgress(again); err != nil || fmt.Sprint(g2) != want {
		t.Fatalf("round trip: %v, %v", g2, err)
	}
}

func TestParseEgressNamesRejects(t *testing.T) {
	long := strings.Repeat("a", 63)
	for _, s := range []string{
		"tcp:*:443", "tcp:*.com:443", "tcp:com:443", // as wide as 0.0.0.0/0, or no full name
		"tcp:a.*.example.com:443", "tcp:x*.example.com:443", "tcp:*.*.example.com:443",
		"tcp:example.com.:443", "tcp:.example.com:443", "tcp:a..example.com:443", "tcp::443",
		"tcp:-a.example.com:443", "tcp:a-.example.com:443", "tcp:a b.example.com:443", "tcp:\u00e9.example.com:443",
		"tcp:" + long + "a.example.com:443",
		"tcp:" + strings.Join([]string{long, long, long, long}, ".") + ":443", // 255 characters
		"tcp:" + strings.Repeat("a.", maxEgressNameLabels-1) + "example.com:443",
		"tcp:256.1.1.1:443", "tcp:1.2.3:443", // mistyped addresses
		"tcp:localhost:443", "tcp:db.localhost:443", "tcp:*.localhost:443", // the loopback
		"tcp:example.com/24:443", "tcp:example.com:0",
		"icmp:example.com",
		"dns:127.0.0.53", "dns:169.254.1.1", // hard ranges
		"dns:198.51.100.0/24", "dns:0.0.0.0/0", "dns:198.51.100.53:53", "dns:ns.example.com",
	} {
		if got, err := ParseEgress([]string{"dns:198.51.100.53", s}); err == nil {
			t.Errorf("%q: accepted as %v", s, got)
		}
	}
	if _, err := ParseEgress([]string{"udp:198.51.100.53:53", "tcp:api.example.com:443"}); err == nil || !strings.Contains(err.Error(), "dns:") {
		t.Errorf("a name with no dns: server: %v, want an error that says to declare one", err)
	}
	many := []string{"dns:198.51.100.53", "tcp:api.example.com:443"}
	for i := range MaxEgressRulesPerName {
		many = append(many, fmt.Sprintf("tcp:*.example.com:%d", 8000+i))
	}
	if _, err := ParseEgress(many); err == nil || !strings.Contains(err.Error(), "at most 8") {
		t.Errorf("%d ports on one name: %v, want a limit error", len(many)-1, err)
	}
	if _, err := ParseEgress(many[:len(many)-1]); err != nil {
		t.Errorf("%d ports on one name: %v", len(many)-2, err)
	}
}

// The most specific name's entry holds the rules of the wildcards above it.
func TestEgressNameRules(t *testing.T) {
	rules, err := ParseEgress([]string{"dns:198.51.100.53", "tcp:api.example.com:443", "tcp:*.example.com:443", "udp:*.example.com:443",
		"tcp:*.b.example.com:80", "tcp:example.com:22", "tcp:notexample.com:23"})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"api.example.com": "[tcp:api.example.com:443 udp:*.example.com:443]",
		"*.example.com":   "[tcp:*.example.com:443 udp:*.example.com:443]",
		"*.b.example.com": "[tcp:*.example.com:443 udp:*.example.com:443 tcp:*.b.example.com:80]",
		"example.com":     "[tcp:example.com:22]",
		"notexample.com":  "[tcp:notexample.com:23]",
	}
	got := EgressNameRules(rules)
	if len(got) != len(want) {
		t.Errorf("got %v", got)
	}
	for n, w := range want {
		if fmt.Sprint(got[n]) != w {
			t.Errorf("%s: %v, want %s", n, got[n], w)
		}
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

func TestValidateEgressMaxAge(t *testing.T) {
	for _, c := range []struct {
		network string
		age     uint32
		ok      bool
	}{{NetworkPod, 0, true}, {NetworkPod, 59, false}, {NetworkPod, 60, true}, {NetworkPod, 604800, true}, {NetworkPod, 604801, false},
		{NetworkHost, 0, true}, {NetworkHost, 60, false}} {
		if err := (Spec{Name: "a", Image: "img", Network: c.network, EgressMaxAge: c.age}).Validate(); (err == nil) != c.ok {
			t.Errorf("network %s, egress_max_age %d: %v, want ok = %v", c.network, c.age, err, c.ok)
		}
	}
}

// Egress is not in the spec hash: changing it must not recreate the container.
func TestEgressNotInSpecHash(t *testing.T) {
	a := Spec{Name: "a", Image: "img", Network: NetworkPod}
	b := a
	b.Egress, b.EgressMaxAge = []string{"tcp:203.0.113.0/24:443"}, 60
	if specHash(a) != specHash(b) {
		t.Fatal("egress changed the spec hash")
	}
}

func TestEndpointsCarryEgress(t *testing.T) {
	f := newFake()
	e := NewEngine(f, nil)
	ctx := context.Background()
	pod := Spec{Name: "runner", Image: "a:1", Network: NetworkPod, Egress: []string{"tcp:203.0.113.0/24:443"}, EgressMaxAge: 90}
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
	if eps[0].EgressMaxAge != 90*time.Second {
		t.Fatalf("EgressMaxAge %v, want 90s", eps[0].EgressMaxAge)
	}
}

func TestEgressWithoutNames(t *testing.T) {
	many := []string{"tcp:api.example.com:443"}
	for i := range MaxEgressRules - 1 {
		many = append(many, fmt.Sprintf("dns:198.51.100.%d", i+1))
	}
	for _, c := range []struct {
		in, want []string
		changed  bool
	}{
		{nil, nil, false},
		{[]string{"tcp:203.0.113.0/24:443", "udp:0.0.0.0/0:53"}, []string{"tcp:203.0.113.0/24:443", "udp:0.0.0.0/0:53"}, false},
		{[]string{"dns:198.51.100.53", "tcp:203.0.113.0/24:443", "tcp:*.example.com", "udp:198.51.100.53:53"},
			[]string{"tcp:203.0.113.0/24:443", "udp:198.51.100.53:53", "tcp:198.51.100.53:53"}, true},
	} {
		if got, changed := EgressWithoutNames(c.in); !slices.Equal(got, c.want) || changed != c.changed {
			t.Errorf("%v: %v, %v; want %v, %v", c.in, got, changed, c.want, c.changed)
		}
	}
	got, _ := EgressWithoutNames(many)
	rules, err := ParseEgress(got)
	if err != nil || len(rules) != MaxEgressRules {
		t.Fatalf("%d rules, %v; want as many as fit", len(rules), err)
	}
	udp := 0
	for _, r := range rules {
		if r.Proto == "udp" {
			udp++
		}
	}
	if udp != MaxEgressRules-1 {
		t.Errorf("%d servers can be asked over UDP, want all %d", udp, MaxEgressRules-1)
	}
}

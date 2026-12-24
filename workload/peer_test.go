package workload

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestParsePeerPorts(t *testing.T) {
	got, err := ParsePeerPorts("llm", []string{"tcp:8080:nodewatch", "udp:5353:nodewatch", "tcp:8080:other"})
	if err != nil {
		t.Fatal(err)
	}
	want := []PeerPort{{"tcp", 8080, "nodewatch"}, {"udp", 5353, "nodewatch"}, {"tcp", 8080, "other"}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if s := got[0].String(); s != "tcp:8080:nodewatch" {
		t.Errorf("String() = %q", s)
	}
	bad := map[string][]string{
		"want proto:port:container":  {"tcp:8080"},
		"only tcp and udp":           {"sctp:8080:a"},
		"bad port number":            {"tcp:0:a"},
		"no container name":          {"tcp:8080:"},
		"names the container itself": {"tcp:8080:llm"},
		"declared twice":             {"tcp:8080:a", "tcp:8080:a"},
	}
	for msg, entries := range bad {
		if _, err := ParsePeerPorts("llm", entries); err == nil || !strings.Contains(err.Error(), msg) {
			t.Errorf("%v: err %v, want %q", entries, err, msg)
		}
	}
	many := make([]string, MaxPeerPorts+1)
	for i := range many {
		many[i] = fmt.Sprintf("tcp:%d:a", 1000+i)
	}
	if _, err := ParsePeerPorts("llm", many); err == nil {
		t.Error("more than MaxPeerPorts entries accepted")
	}
}

func TestValidatePeerPorts(t *testing.T) {
	ok := Spec{Name: "llm", Image: "img", Network: NetworkPod, PeerPorts: []string{"tcp:8080:nodewatch"}}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	host := Spec{Name: "llm", Image: "img", PeerPorts: []string{"tcp:8080:nodewatch"}}
	if err := host.Validate(); err == nil || !strings.Contains(err.Error(), "peer_ports need network") {
		t.Errorf("host network: %v, want a peer_ports-need-network error", err)
	}
	self := Spec{Name: "llm", Image: "img", Network: NetworkPod, PeerPorts: []string{"tcp:8080:llm"}}
	if err := self.Validate(); err == nil {
		t.Error("a peer port naming the container itself was accepted")
	}
}

// PeerPorts are enforced by the datapath: changing them does not recreate
// the container.
func TestPeerPortsNotInSpecHash(t *testing.T) {
	a := Spec{Name: "llm", Image: "img", Network: NetworkPod}
	b := a
	b.PeerPorts = []string{"tcp:8080:nodewatch"}
	if specHash(a) != specHash(b) {
		t.Error("peer_ports changed the spec hash")
	}
}

func TestParsePeerPortGroup(t *testing.T) {
	got, err := ParsePeerPorts("llm", []string{"tcp:8080:group:workers", "tcp:8080:workers"})
	if err != nil {
		t.Fatal(err)
	}
	if g, ok := got[0].Group(); !ok || g != "workers" || got[0].String() != "tcp:8080:group:workers" {
		t.Errorf("%+v: group %q, %v", got[0], g, ok)
	}
	if g, ok := got[1].Group(); ok {
		t.Errorf("%+v names the container workers, not a group (%q)", got[1], g)
	}
	for _, bad := range []string{"tcp:8080:group:", "tcp:8080:group:Workers", "tcp:8080:group:a:b", "tcp:8080:group:-a"} {
		if _, err := ParsePeerPorts("llm", []string{bad}); err == nil || !strings.Contains(err.Error(), "group name") {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

func TestValidatePeerGroups(t *testing.T) {
	many := make([]string, MaxPeerGroups+1)
	for i := range many {
		many[i] = fmt.Sprintf("g%d", i)
	}
	for _, c := range []struct {
		network string
		groups  []string
		want    string // "": accepted
	}{
		{NetworkHost, nil, ""},
		{NetworkPod, many[:MaxPeerGroups], ""},
		{NetworkPod, many, "at most"},
		{NetworkHost, []string{"a"}, "need network"},
		{"", []string{"a"}, "need network"},
		{NetworkPod, []string{"a", "a"}, "twice"},
		{NetworkPod, []string{"A"}, "must match"},
		{NetworkPod, []string{""}, "must match"},
		{NetworkPod, []string{"a:b"}, "must match"},
	} {
		err := ValidatePeerGroups(c.network, c.groups)
		if (err == nil) != (c.want == "") || err != nil && !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q %v: %v, want %q", c.network, c.groups, err, c.want)
		}
	}
}

// Every member gets an entry for each port of the group, the container itself none. The
// port stays claimed (an entry with no caller) also while the group is empty.
func TestPeerPortsWithGroups(t *testing.T) {
	got, err := PeerPortsWithGroups("llm", []string{"tcp:80:db"},
		[]string{"tcp:8080:group:workers", "udp:53:group:workers", "tcp:90:group:empty"},
		[]string{"workers:w1", "workers:llm", "workers:odd:name", "other:x"})
	if err != nil {
		t.Fatal(err)
	}
	want := []PeerPort{{"tcp", 80, "db"},
		{"tcp", 8080, ""}, {"tcp", 8080, "w1"}, {"tcp", 8080, "odd:name"},
		{"udp", 53, ""}, {"udp", 53, "w1"}, {"udp", 53, "odd:name"},
		{"tcp", 90, ""}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	for _, bad := range [][2]string{{"tcp:80:db", "workers:w1"}, {"tcp:80:group:workers", "workers"}, {"tcp:80:group:workers", "workers:"}} {
		if _, err := PeerPortsWithGroups("llm", nil, bad[:1], bad[1:]); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}

// Somebody joining a group does not recreate the container that lets the group in.
func TestPeerGroupsNotInSpecHash(t *testing.T) {
	a := Spec{Name: "llm", Image: "img", Network: NetworkPod}
	b := a
	b.PeerGroupPorts, b.PeerGroupMembers = []string{"tcp:80:group:workers"}, []string{"workers:w1"}
	if specHash(a) != specHash(b) {
		t.Error("peer groups changed the spec hash")
	}
}

package workload

import (
	"fmt"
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

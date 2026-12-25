//go:build linux

package netmgr

import (
	"net/netip"
	"os"
	"strings"
	"testing"
)

// TestUpdateVIPTurnsMTUProbingOn: a node with a VIP has TCP MTU probing with a floor, and
// what someone set to other than the defaults stays. Run like TestUpdateRemoteAcrossRestart.
func TestUpdateVIPTurnsMTUProbingOn(t *testing.T) {
	ownNetns(t)
	type setting struct{ probing, floor string }
	for _, c := range []struct{ before, after setting }{
		{setting{"0", "48"}, setting{"1", "512"}},
		{setting{"1", "512"}, setting{"1", "512"}},
		{setting{"2", "1000"}, setting{"2", "1000"}},
	} {
		for path, v := range map[string]string{tcpMTUProbing: c.before.probing, tcpMTUProbeFloor: c.before.floor} {
			if err := os.WriteFile(path, []byte(v), 0); err != nil {
				t.Fatal(err)
			}
		}
		m, err := NewVIPManager()
		if err != nil {
			t.Fatal(err)
		}
		if err := m.UpdateVIP(netip.MustParsePrefix("192.0.2.10/32"), discard()); err != nil {
			t.Fatal(err)
		}
		read := func(path string) string {
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			return strings.TrimSpace(string(b))
		}
		if got := (setting{read(tcpMTUProbing), read(tcpMTUProbeFloor)}); got != c.after {
			t.Errorf("after UpdateVIP %+v, was %+v; want %+v", got, c.before, c.after)
		}
	}
}

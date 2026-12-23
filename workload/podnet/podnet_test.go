package podnet

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
)

const sbx = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestNames(t *testing.T) {
	host, err := HostVethName(sbx)
	if err != nil || host != "ksc0123456789ab" || len(host) != 15 {
		t.Fatalf("HostVethName = %q, %v", host, err)
	}
	mac, err := PodMAC(sbx)
	if err != nil || mac.String() != "02:01:23:45:67:89" {
		t.Fatalf("PodMAC = %v, %v", mac, err)
	}
	if mac[0]&0x01 != 0 || mac[0]&0x02 == 0 {
		t.Fatalf("PodMAC %v must be unicast + locally administered", mac)
	}
	hmac, err := HostMAC(sbx)
	if err != nil || hmac.String() != "06:01:23:45:67:89" {
		t.Fatalf("HostMAC = %v, %v", hmac, err)
	}
	if hmac[0]&0x01 != 0 || hmac[0]&0x02 == 0 {
		t.Fatalf("HostMAC %v must be unicast + locally administered", hmac)
	}
	for _, bad := range []string{"", "0123", "zzzzzzzzzzzzzzzz", "0123456789AB0000"} {
		if _, err := HostVethName(bad); err == nil {
			t.Errorf("HostVethName(%q): expected error", bad)
		}
	}
}

func TestPodIPv6(t *testing.T) {
	ip := netip.MustParseAddr("10.200.0.2")
	got := PodIPv6(ip)
	if want := netip.MustParseAddr("fd29:f031:e77e::0ac8:0002"); got != want {
		t.Errorf("PodIPv6(%v) = %v, want %v", ip, got, want)
	}
}

func newTestIPAM(t *testing.T, subnet string) *IPAM {
	t.Helper()
	m, err := NewIPAM(t.TempDir(), netip.MustParsePrefix(subnet))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestIPAMAllocateReuseRelease(t *testing.T) {
	m := newTestIPAM(t, "10.200.0.0/24")
	a, err := m.Allocate("A")
	if err != nil || a.String() != "10.200.0.2" {
		t.Fatalf("first = %v, %v (want .2: .0 network, .1 skipped)", a, err)
	}
	b, _ := m.Allocate("B")
	if b.String() != "10.200.0.3" {
		t.Fatalf("second = %v", b)
	}
	if again, _ := m.Allocate("A"); again != a {
		t.Fatalf("retried ADD for A got %v, want %v", again, a)
	}
	if err := m.Release("A"); err != nil {
		t.Fatal(err)
	}
	if err := m.Release("A"); err != nil {
		t.Fatalf("double release must be a no-op: %v", err)
	}
	if _, ok, _ := m.Lookup("A"); ok {
		t.Fatal("A still holds an IP after release")
	}
	if c, _ := m.Allocate("C"); c != a {
		t.Fatalf("freed .2 not reused: got %v", c)
	}
}

func TestIPAMExhaustion(t *testing.T) {
	m := newTestIPAM(t, "10.200.0.0/29") // .2-.6 usable
	for i := 0; i < 5; i++ {
		if _, err := m.Allocate(string(rune('a' + i))); err != nil {
			t.Fatalf("alloc %d: %v", i, err)
		}
	}
	if ip, err := m.Allocate("f"); err == nil {
		t.Fatalf("expected exhaustion, got %v (broadcast .7 must not be handed out)", ip)
	}
}

func TestIPAMConcurrent(t *testing.T) {
	m := newTestIPAM(t, "10.200.0.0/24")
	var wg sync.WaitGroup
	got := make([]netip.Addr, 20)
	for i := range got {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ip, err := m.Allocate(string(rune('A' + i)))
			if err != nil {
				t.Error(err)
			}
			got[i] = ip
		}(i)
	}
	wg.Wait()
	seen := map[netip.Addr]bool{}
	for _, ip := range got {
		if seen[ip] {
			t.Fatalf("IP %v handed out twice", ip)
		}
		seen[ip] = true
	}
}

// A subnet used up by leases whose owners are gone (their DEL never came):
// Reclaim frees exactly those, keeps the live owners' leases, and the next
// Allocate gets an IP again.
func TestIPAMReclaimExhausted(t *testing.T) {
	m := newTestIPAM(t, "198.51.100.0/29") // .2-.6 usable
	owners := []string{"live1", "gone1", "live2", "gone2", "gone3"}
	ips := map[string]netip.Addr{}
	for _, id := range owners {
		ip, err := m.Allocate(id)
		if err != nil {
			t.Fatal(err)
		}
		ips[id] = ip
	}
	// A lease whose owner was never written: the plugin died inside Allocate.
	if err := os.Remove(filepath.Join(m.dir, ips["gone3"].String())); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(m.dir, ips["gone3"].String()), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Allocate("new"); err == nil {
		t.Fatal("expected exhaustion before Reclaim")
	}
	live := func(id string) bool { return id == "live1" || id == "live2" }
	freed, err := m.Reclaim(live)
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.Addr{ips["gone1"], ips["gone2"], ips["gone3"]}
	slices.SortFunc(freed, netip.Addr.Compare)
	slices.SortFunc(want, netip.Addr.Compare)
	if !slices.Equal(freed, want) {
		t.Fatalf("freed %v, want %v", freed, want)
	}
	for _, id := range []string{"live1", "live2"} {
		if ip, ok, err := m.Lookup(id); err != nil || !ok || ip != ips[id] {
			t.Fatalf("live %s: lease %v %v %v, want %v kept", id, ip, ok, err, ips[id])
		}
	}
	ip, err := m.Allocate("new")
	if err != nil || ip != ips["gone1"] {
		t.Fatalf("Allocate after Reclaim = %v, %v; want the lowest freed %v", ip, err, ips["gone1"])
	}
	// Nothing left to free: the new pod's lease is live from here on.
	if freed, err := m.Reclaim(func(id string) bool { return live(id) || id == "new" }); err != nil || len(freed) != 0 {
		t.Fatalf("second Reclaim freed %v, %v", freed, err)
	}
}

func TestIPAMRejectsBadSubnet(t *testing.T) {
	for _, s := range []string{"fd00::/64", "10.0.0.0/31"} {
		if _, err := NewIPAM(t.TempDir(), netip.MustParsePrefix(s)); err == nil {
			t.Errorf("%s: expected rejection", s)
		}
	}
}

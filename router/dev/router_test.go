package dev

import (
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	pb "github.com/on-keyday/kscale/protobuf/proto"
	"github.com/scrapli/scrapligo/response"
	"github.com/scrapli/scrapligo/util"
)

func TestRouterDiff(t *testing.T) {
	type testCase struct {
		description string
		current     []*pb.AddrPortInfo
		desired     []*pb.AddrPortInfo
		adds        []string
		removes     []string
	}
	/*
		n - none
		e - exists
		current desire add remove
		n       n      n   n
		e       n      n   e
		n       e      e   n
		e       e      n   n
	*/
	cases := []testCase{
		{
			description: "no current, no desired",
			current:     []*pb.AddrPortInfo{},
			desired:     []*pb.AddrPortInfo{},
			adds:        []string{},
			removes:     []string{},
		},
		{
			description: "current exists, no desired",
			current: []*pb.AddrPortInfo{
				{
					Addr:  netip.AddrFrom4([4]byte{192, 168, 0, 1}),
					Ports: []*pb.PortInfo{{Port: 80, Protocol: "tcp"}},
				},
			},
			desired: []*pb.AddrPortInfo{},
			adds:    []string{},
			removes: []string{"no permit tcp any host 192.168.0.1 eq 80"},
		},
		{
			description: "no current, desired exists",
			current:     []*pb.AddrPortInfo{},
			desired: []*pb.AddrPortInfo{
				{
					Addr:  netip.AddrFrom4([4]byte{192, 168, 0, 1}),
					Ports: []*pb.PortInfo{{Port: 80, Protocol: "tcp"}},
				},
			},
			adds:    []string{"permit tcp any host 192.168.0.1 eq 80"},
			removes: []string{},
		},
		{
			description: "both current and desired exist, no change",
			current: []*pb.AddrPortInfo{
				{
					Addr:  netip.AddrFrom4([4]byte{192, 168, 0, 1}),
					Ports: []*pb.PortInfo{{Port: 80, Protocol: "tcp"}},
				},
			},
			desired: []*pb.AddrPortInfo{
				{
					Addr:  netip.AddrFrom4([4]byte{192, 168, 0, 1}),
					Ports: []*pb.PortInfo{{Port: 80, Protocol: "tcp"}},
				},
			},
			adds:    []string{},
			removes: []string{},
		},
		{
			description: "exists but different ports",
			current: []*pb.AddrPortInfo{
				{
					Addr:  netip.AddrFrom4([4]byte{192, 168, 0, 1}),
					Ports: []*pb.PortInfo{{Port: 80, Protocol: "tcp"}},
				},
			},
			desired: []*pb.AddrPortInfo{
				{
					Addr:  netip.AddrFrom4([4]byte{192, 168, 0, 1}),
					Ports: []*pb.PortInfo{{Port: 443, Protocol: "tcp"}},
				},
			},
			adds:    []string{"permit tcp any host 192.168.0.1 eq 443"},
			removes: []string{"no permit tcp any host 192.168.0.1 eq 80"},
		},
		{
			description: "exists but different protocols",
			current: []*pb.AddrPortInfo{
				{
					Addr:  netip.AddrFrom4([4]byte{192, 168, 0, 1}),
					Ports: []*pb.PortInfo{{Port: 53, Protocol: "udp"}},
				},
			},
			desired: []*pb.AddrPortInfo{
				{
					Addr:  netip.AddrFrom4([4]byte{192, 168, 0, 1}),
					Ports: []*pb.PortInfo{{Port: 53, Protocol: "tcp"}},
				},
			},
			adds:    []string{"permit tcp any host 192.168.0.1 eq 53"},
			removes: []string{"no permit udp any host 192.168.0.1 eq 53"},
		},
		{
			description: "address removed",
			current: []*pb.AddrPortInfo{
				{
					Addr:  netip.AddrFrom4([4]byte{192, 168, 0, 1}),
					Ports: []*pb.PortInfo{{Port: 80, Protocol: "tcp"}},
				},
			},
			desired: []*pb.AddrPortInfo{},
			adds:    []string{},
			removes: []string{"no permit tcp any host 192.168.0.1 eq 80"},
		},
		{
			// icmp entries (Port 0) render as "permit icmp any host X echo", not "eq 0" —
			// the router-side gate for the l4lb VIP ICMP echo reply (vip.icmp_echo).
			description: "icmp echo added",
			current: []*pb.AddrPortInfo{
				{
					Addr:  netip.AddrFrom4([4]byte{192, 168, 0, 1}),
					Ports: []*pb.PortInfo{{Port: 443, Protocol: "tcp"}},
				},
			},
			desired: []*pb.AddrPortInfo{
				{
					Addr:  netip.AddrFrom4([4]byte{192, 168, 0, 1}),
					Ports: []*pb.PortInfo{{Port: 443, Protocol: "tcp"}, {Port: 0, Protocol: "icmp"}},
				},
			},
			adds:    []string{"permit icmp any host 192.168.0.1 echo"},
			removes: []string{},
		},
		{
			description: "icmp echo removed",
			current: []*pb.AddrPortInfo{
				{
					Addr:  netip.AddrFrom4([4]byte{192, 168, 0, 1}),
					Ports: []*pb.PortInfo{{Port: 0, Protocol: "icmp"}},
				},
			},
			desired: []*pb.AddrPortInfo{
				{
					Addr:  netip.AddrFrom4([4]byte{192, 168, 0, 1}),
					Ports: []*pb.PortInfo{},
				},
			},
			adds:    []string{},
			removes: []string{"no permit icmp any host 192.168.0.1 echo"},
		},
		{
			description: "icmp echo unchanged",
			current: []*pb.AddrPortInfo{
				{
					Addr:  netip.AddrFrom4([4]byte{192, 168, 0, 1}),
					Ports: []*pb.PortInfo{{Port: 0, Protocol: "icmp"}},
				},
			},
			desired: []*pb.AddrPortInfo{
				{
					Addr:  netip.AddrFrom4([4]byte{192, 168, 0, 1}),
					Ports: []*pb.PortInfo{{Port: 0, Protocol: "icmp"}},
				},
			},
			adds:    []string{},
			removes: []string{},
		},
		{
			// a source-limited permit is a different entry from the any-source one
			description: "source added to an open port",
			current: []*pb.AddrPortInfo{
				{
					Addr:  netip.AddrFrom4([4]byte{192, 168, 0, 1}),
					Ports: []*pb.PortInfo{{Port: 8539, Protocol: "tcp"}},
				},
			},
			desired: []*pb.AddrPortInfo{
				{
					Addr:  netip.AddrFrom4([4]byte{192, 168, 0, 1}),
					Ports: []*pb.PortInfo{{Port: 8539, Protocol: "tcp", Source: "203.0.113.5"}, {Port: 0, Protocol: "icmp", Source: "203.0.113.5"}},
				},
			},
			adds: []string{
				"permit tcp host 203.0.113.5 host 192.168.0.1 eq 8539",
				"permit icmp host 203.0.113.5 host 192.168.0.1 echo",
			},
			removes: []string{"no permit tcp any host 192.168.0.1 eq 8539"},
		},
		{
			description: "source changed",
			current: []*pb.AddrPortInfo{
				{
					Addr:  netip.AddrFrom4([4]byte{192, 168, 0, 1}),
					Ports: []*pb.PortInfo{{Port: 8539, Protocol: "tcp", Source: "203.0.113.5"}},
				},
			},
			desired: []*pb.AddrPortInfo{
				{
					Addr:  netip.AddrFrom4([4]byte{192, 168, 0, 1}),
					Ports: []*pb.PortInfo{{Port: 8539, Protocol: "tcp", Source: "198.51.100.7"}},
				},
			},
			adds:    []string{"permit tcp host 198.51.100.7 host 192.168.0.1 eq 8539"},
			removes: []string{"no permit tcp host 203.0.113.5 host 192.168.0.1 eq 8539"},
		},
		{
			description: "source unchanged",
			current: []*pb.AddrPortInfo{
				{
					Addr:  netip.AddrFrom4([4]byte{192, 168, 0, 1}),
					Ports: []*pb.PortInfo{{Port: 8539, Protocol: "tcp", Source: "203.0.113.5"}},
				},
			},
			desired: []*pb.AddrPortInfo{
				{
					Addr:  netip.AddrFrom4([4]byte{192, 168, 0, 1}),
					Ports: []*pb.PortInfo{{Port: 8539, Protocol: "tcp", Source: "203.0.113.5"}},
				},
			},
			adds:    []string{},
			removes: []string{},
		},
		{
			description: "multiple addresses and ports",
			current: []*pb.AddrPortInfo{
				{
					Addr:  netip.AddrFrom4([4]byte{192, 168, 0, 1}),
					Ports: []*pb.PortInfo{{Port: 80, Protocol: "tcp"}, {Port: 22, Protocol: "tcp"}},
				},
				{
					Addr:  netip.AddrFrom4([4]byte{192, 168, 0, 2}),
					Ports: []*pb.PortInfo{{Port: 53, Protocol: "udp"}},
				},
			},
			desired: []*pb.AddrPortInfo{
				{
					Addr:  netip.AddrFrom4([4]byte{192, 168, 0, 1}),
					Ports: []*pb.PortInfo{{Port: 22, Protocol: "tcp"}, {Port: 443, Protocol: "tcp"}},
				},
				{
					Addr:  netip.AddrFrom4([4]byte{192, 168, 0, 3}),
					Ports: []*pb.PortInfo{{Port: 80, Protocol: "tcp"}},
				},
			},
			adds: []string{
				"permit tcp any host 192.168.0.1 eq 443",
				"permit tcp any host 192.168.0.3 eq 80",
			},
			removes: []string{
				"no permit tcp any host 192.168.0.1 eq 80",
				"no permit udp any host 192.168.0.2 eq 53",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.description, func(t *testing.T) {
			client := &Client{}
			adds, removes := client.calculateDiff(tc.current, tc.desired)
			if len(adds) != len(tc.adds) {
				t.Errorf("expected adds length %d, got %d", len(tc.adds), len(adds))
			}
			for i, add := range adds {
				if add != tc.adds[i] {
					t.Errorf("expected add %s, got %s", tc.adds[i], add)
				}
			}
			if len(removes) != len(tc.removes) {
				t.Errorf("expected removes length %d, got %d", len(tc.removes), len(removes))
			}
			for i, remove := range removes {
				if remove != tc.removes[i] {
					t.Errorf("expected remove %s, got %s", tc.removes[i], remove)
				}
			}
		})
	}
}

func TestParseACLResponse(t *testing.T) {
	client := &Client{}
	// The icmp echo line must be parsed too — invisible lines are never removed and
	// get re-added on every sync. The trailing "(5 matches)" mirrors real IOS output.
	response := `permit tcp any host 192.168.0.1 eq 80
permit udp any host 192.168.0.2 eq 53
permit tcp any host 192.168.0.3 eq 22
permit icmp any host 192.168.0.4 echo (5 matches)
    60 permit tcp host 203.0.113.5 host 192.168.0.5 eq 8539 (12 matches)
    70 permit icmp host 203.0.113.5 host 192.168.0.5 echo
`
	ports, err := client.parseCurrentAclResponse(response, slog.Default())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	expected := []*pb.AddrPortInfo{
		{
			Addr: netip.AddrFrom4([4]byte{192, 168, 0, 1}),
			Ports: []*pb.PortInfo{
				{Port: 80, Protocol: "tcp"},
			},
		},
		{
			Addr: netip.AddrFrom4([4]byte{192, 168, 0, 2}),
			Ports: []*pb.PortInfo{
				{Port: 53, Protocol: "udp"},
			},
		},
		{
			Addr: netip.AddrFrom4([4]byte{192, 168, 0, 3}),
			Ports: []*pb.PortInfo{
				{Port: 22, Protocol: "tcp"},
			},
		},
		{
			Addr: netip.AddrFrom4([4]byte{192, 168, 0, 4}),
			Ports: []*pb.PortInfo{
				{Port: 0, Protocol: "icmp"},
			},
		},
		{
			// source-limited lines, as IOS prints them (sequence number, "host <src>")
			Addr: netip.AddrFrom4([4]byte{192, 168, 0, 5}),
			Ports: []*pb.PortInfo{
				{Port: 8539, Protocol: "tcp", Source: "203.0.113.5"},
				{Port: 0, Protocol: "icmp", Source: "203.0.113.5"},
			},
		},
	}
	if len(ports) != len(expected) {
		t.Fatalf("expected %d entries, got %d", len(expected), len(ports))
	}
	for i, portInfo := range ports {
		if portInfo.Addr != expected[i].Addr {
			t.Errorf("expected addr %s, got %s", expected[i].Addr, portInfo.Addr)
		}
		if len(portInfo.Ports) != len(expected[i].Ports) {
			t.Fatalf("expected %d ports for addr %s, got %d", len(expected[i].Ports), portInfo.Addr, len(portInfo.Ports))
		}
		for j, port := range portInfo.Ports {
			if port.Port != expected[i].Ports[j].Port || port.Protocol != expected[i].Ports[j].Protocol || port.Source != expected[i].Ports[j].Source {
				t.Errorf("expected port %+v, got %+v", expected[i].Ports[j], port)
			}
		}
	}
}

// fakeRouter answers the commands of SyncACL as IOS does: the ACLs in use and the saved
// ones, and the reload that is scheduled.
type fakeRouter struct {
	acl, saved map[string][]string
	reload     string // the reason of the scheduled reload, "" = none
	configs    int    // how often SendConfigs was called
	saves      int

	fail     string // the command (a prefix of it) at which the connection breaks, after its effect
	cutAfter int    // break the connection after so many lines of a change (0: never)
	noReason bool   // it does not take "reason"
	inReason bool   // it takes "reason" for a part of the reason, as classic IOS does
	ignore   bool   // it does not schedule a reload, and says nothing
	mute     bool   // show reload prints something else
	muteSet  bool   // the same, but only while a reload is scheduled
	noSave   bool   // write memory fails, and says so in its output only
	reject   bool   // it refuses the last line of a change
	locked   bool   // someone holds the configuration lock
	lockout  bool   // a change keeps new logins out, but not the open connection
	theirs   string // the reason of a reload that someone schedules during the change
}

func newFakeRouter() *fakeRouter {
	return &fakeRouter{acl: map[string][]string{}, saved: map[string][]string{}}
}

func same(a, b map[string][]string) bool {
	return maps.EqualFunc(a, b, func(x, y []string) bool { return slices.Equal(x, y) })
}

func clone(m map[string][]string) map[string][]string {
	out := map[string][]string{}
	for k, v := range m {
		out[k] = slices.Clone(v)
	}
	return out
}

// reboot is the scheduled reload coming due.
func (r *fakeRouter) reboot(t *testing.T) {
	t.Helper()
	if r.reload == "" {
		t.Fatal("no reload is scheduled: the router stays as it is")
	}
	r.acl, r.reload = clone(r.saved), ""
}

func (r *fakeRouter) SendCommand(cmd string, _ ...util.Option) (*response.Response, error) {
	cmd = strings.TrimSpace(cmd)
	out := ""
	switch {
	case cmd == "write memory" && r.noSave:
		out = "startup-config file open failed (Device or resource busy)"
	case cmd == "write memory":
		out = "Building configuration...\n[OK]"
		r.saved = clone(r.acl)
		r.saves++
	case cmd == "reload cancel":
		r.reload = ""
	case strings.HasPrefix(cmd, "reload in 5"):
		reason, given := strings.CutPrefix(cmd, "reload in 5 reason ")
		switch {
		case given && r.noReason:
			out = "% Invalid input detected at '^' marker."
		case !same(r.acl, r.saved):
			return nil, errors.New("timeout at: System configuration has been modified. Save? [yes/no]:")
		case r.ignore:
		case given:
			r.reload = reason
			if r.inReason {
				r.reload = "reason " + reason
			}
		default:
			r.reload = "Reload Command"
		}
	case cmd == "show reload" && (r.mute || r.muteSet && r.reload != ""):
		out = "something else"
	case cmd == "show reload" && r.reload == "":
		out = "No reload is scheduled."
	case cmd == "show reload":
		out = "Reload scheduled for 12:00:00 UTC Thu Jan 1 2026 (in 4 minutes) by admin on vty0 (203.0.113.1)\nReload reason: " + r.reload + "\n"
	case strings.HasPrefix(cmd, "show access-lists "):
		out = strings.Join(r.acl[strings.TrimPrefix(cmd, "show access-lists ")], "\n")
		out = strings.ReplaceAll(out, "eq 53", "eq domain")
	}
	if r.fail != "" && strings.HasPrefix(cmd, r.fail) {
		return nil, errors.New("connection lost")
	}
	return &response.Response{Result: out}, nil
}

func (r *fakeRouter) SendConfigs(lines []string, _ ...util.Option) (*response.MultiResponse, error) {
	if r.locked {
		return nil, fmt.Errorf("%w: configure terminal", util.ErrPrivilegeError)
	}
	r.configs++
	acl := strings.TrimPrefix(lines[0], "ip access-list extended ")
	if r.theirs != "" {
		r.reload = r.theirs
	}
	for i, l := range lines[1:] {
		if r.reject && i == len(lines)-2 {
			return &response.MultiResponse{Failed: errors.New("% Invalid input detected")}, nil
		}
		if gone, ok := strings.CutPrefix(l, "no "); ok {
			r.acl[acl] = slices.DeleteFunc(r.acl[acl], func(s string) bool { return s == gone })
		} else {
			r.acl[acl] = append(r.acl[acl], l)
		}
		if i+1 == r.cutAfter {
			return nil, errors.New("connection lost")
		}
	}
	return &response.MultiResponse{}, nil
}

func (r *fakeRouter) Close() error { return nil }

func permit(port string) string { return "permit tcp any host 203.0.113.10 eq " + port }

func newTestClient(r *fakeRouter) *Client {
	c := NewClient("", "", "")
	c.SetVIP(netip.MustParseAddr("203.0.113.10"))
	c.dial = func() (session, error) {
		if r.lockout && r.configs > 0 {
			return nil, errors.New("connection refused")
		}
		return r, nil
	}
	return c
}

func syncACL(c *Client, acl string, ports ...uint16) error {
	var infos []*pb.PortInfo
	for _, p := range ports {
		infos = append(infos, &pb.PortInfo{Port: p, Protocol: "tcp"})
	}
	_, err := c.SyncACL(acl, infos, false, slog.New(slog.DiscardHandler))
	return err
}

func wantErr(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("err = %v, want one with %q", err, want)
	}
}

// want checks what the router has in use and saved for an ACL, and its scheduled reload.
func (r *fakeRouter) want(t *testing.T, what, acl string, inUse, saved []string, reload string) {
	t.Helper()
	if !slices.Equal(r.acl[acl], inUse) || !slices.Equal(r.saved[acl], saved) || r.reload != reload {
		t.Errorf("%s: %s in use %q, saved %q, reload %q; want %q, %q, %q", what, acl, r.acl[acl], r.saved[acl], r.reload, inUse, saved, reload)
	}
}

// The ACLs are IPv4: an IPv6 VIP told after or before the IPv4 one takes no permit of the
// IPv4 one away and adds none, and its deletion leaves the IPv4 one as well.
func TestSyncACLIgnoresIPv6VIP(t *testing.T) {
	v4, v6 := netip.MustParseAddr("203.0.113.10"), netip.MustParseAddr("2001:db8::10")
	for _, c := range []struct {
		name string
		tell func(*Client)
	}{
		{"IPv4, IPv6", func(c *Client) { c.SetVIP(v4); c.SetVIP(v6) }},
		{"IPv6, IPv4", func(c *Client) { c.SetVIP(v6); c.SetVIP(v4) }},
		{"IPv6 deleted", func(c *Client) { c.SetVIP(v4); c.SetVIP(v6); c.RemoveVIP(v6) }},
	} {
		r := newFakeRouter()
		r.acl["acl1"] = []string{permit("80"), permit("443")}
		cl := newTestClient(r)
		cl.VIP = nil
		c.tell(cl)
		diff, err := cl.SyncACL("acl1", []*pb.PortInfo{{Port: 443, Protocol: "tcp"}, {Port: 8443, Protocol: "tcp"}}, true, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if !slices.Equal(diff.Add, []string{permit("8443")}) || !slices.Equal(diff.Remove, []string{"no " + permit("80")}) {
			t.Errorf("%s: add %q, remove %q", c.name, diff.Add, diff.Remove)
		}
	}
}

func TestSyncACL(t *testing.T) {
	r := newFakeRouter()
	c := newTestClient(r)
	if err := syncACL(c, "edge", 80, 8443); err != nil {
		t.Fatal(err)
	}
	both := []string{permit("80"), permit("8443")}
	r.want(t, "opened", "edge", both, both, "")
	saves := r.saves
	if err := syncACL(c, "edge", 8443, 80); err != nil || r.saves != saves || r.configs != 1 {
		t.Errorf("in sync: err = %v, %d saves, %d changes", err, r.saves-saves, r.configs)
	}
	if err := syncACL(c, "edge"); err != nil {
		t.Fatal(err)
	}
	r.want(t, "closed", "edge", nil, nil, "")
}

// A sync that lost the connection after the whole change leaves a reload that takes it
// back. The next one finds nothing to change, and calls the reload off instead of
// reporting a success that is undone minutes later; also when the agent restarted.
func TestSyncACLSettlesCompleteChange(t *testing.T) {
	for _, restarted := range []bool{false, true} {
		r := newFakeRouter()
		c := newTestClient(r)
		r.fail = "show privilege"
		wantErr(t, syncACL(c, "edge", 8443), "lost the connection")
		r.want(t, "cut off", "edge", []string{permit("8443")}, nil, "kscale-acl-edge")
		if restarted {
			c = newTestClient(r)
		}
		r.fail = ""
		if _, err := c.SyncACL("edge", []*pb.PortInfo{{Port: 8443, Protocol: "tcp"}}, true, slog.New(slog.DiscardHandler)); err != nil {
			t.Error(err)
		}
		r.want(t, "a dry run changes nothing", "edge", []string{permit("8443")}, nil, "kscale-acl-edge")
		if err := syncACL(c, "edge", 8443); err != nil {
			t.Error(err)
		}
		r.want(t, "settled", "edge", []string{permit("8443")}, []string{permit("8443")}, "")
	}
}

// The reload was called off, but the connection broke before the change was saved: the
// next sync saves it.
func TestSyncACLSavesAfterCancel(t *testing.T) {
	r := newFakeRouter()
	c := newTestClient(r)
	r.fail = "reload cancel"
	wantErr(t, syncACL(c, "edge", 8443), "not for good")
	r.want(t, "not saved", "edge", []string{permit("8443")}, nil, "")
	r.fail = ""
	if err := syncACL(c, "edge", 8443); err != nil {
		t.Error(err)
	}
	r.want(t, "saved", "edge", []string{permit("8443")}, []string{permit("8443")}, "")
}

// A change cut off halfway is neither completed nor saved: the router goes back. Another
// ACL that is in sync does not touch the reload meanwhile, and one that is not waits.
func TestSyncACLLeavesPartialChangeToReload(t *testing.T) {
	for _, restarted := range []bool{false, true} {
		r := newFakeRouter()
		c := newTestClient(r)
		if err := syncACL(c, "edge", 80); err != nil {
			t.Fatal(err)
		}
		if err := syncACL(c, "mgmt", 22); err != nil {
			t.Fatal(err)
		}
		r.cutAfter = 1 // the removal of 80
		wantErr(t, syncACL(c, "edge", 8443), "was cut off")
		r.cutAfter = 0
		if restarted {
			c = newTestClient(r)
		}
		old := []string{permit("80")}
		if err := syncACL(c, "mgmt", 22); err != nil {
			t.Errorf("another ACL, in sync: %v", err)
		}
		r.want(t, "after another ACL in sync", "edge", nil, old, "kscale-acl-edge")
		wantErr(t, syncACL(c, "mgmt", 23), "a reload is scheduled")
		wantErr(t, syncACL(c, "edge", 8443), "goes back to its saved configuration")
		wantErr(t, syncACL(c, "edge", 9000), "goes back to its saved configuration")
		r.want(t, "after the retries", "edge", nil, old, "kscale-acl-edge")
		r.reboot(t)
		r.want(t, "after the reload", "edge", old, old, "")
		if err := syncACL(c, "mgmt", 23); err != nil {
			t.Errorf("another ACL after the reload: %v", err)
		}
		if !restarted {
			wantErr(t, syncACL(c, "edge", 9000), `"no permit tcp any host 203.0.113.10 eq 80" failed before`)
		}
		if err := syncACL(c, "edge", 80, 9000); err != nil {
			t.Errorf("a change without a line of the cut-off one: %v", err)
		}
	}
}

// A change that cuts the connection to the router is made once, however often it is
// tried again, and not again after another declaration came in between.
func TestSyncACLDoesNotRepeatCutOffChange(t *testing.T) {
	r := newFakeRouter()
	c := newTestClient(r)
	r.cutAfter = 1
	wantErr(t, syncACL(c, "edge", 8443, 80), "was cut off")
	r.reboot(t)
	saves := r.saves
	for range 3 {
		wantErr(t, syncACL(c, "edge", 80, 8443), "not tried again by itself")
	}
	if r.configs != 1 || r.saves != saves || r.reload != "" {
		t.Errorf("%d changes, %d saves, reload %q", r.configs, r.saves-saves, r.reload)
	}
	r.cutAfter = 0
	if err := syncACL(c, "edge", 9000); err != nil {
		t.Errorf("another declaration: %v", err)
	}
	wantErr(t, syncACL(c, "edge", 9000, 8443), "not tried again by itself")
	r.acl["edge"] = []string{permit("80"), permit("8443")} // made by hand
	if err := syncACL(c, "edge", 80, 8443); err != nil {
		t.Errorf("made by hand: %v", err)
	}
	r.acl["edge"] = nil
	if err := syncACL(c, "edge", 80, 8443); err != nil {
		t.Errorf("known to do no harm: %v", err)
	}
}

// A reload that someone scheduled for their own work is neither called off nor used, and
// their unsaved work is not saved, also after a change of ours was cut off.
func TestSyncACLLeavesForeignReloadAlone(t *testing.T) {
	r := newFakeRouter()
	c := newTestClient(r)
	r.fail = "show privilege"
	wantErr(t, syncACL(c, "edge", 8443), "lost the connection")
	r.fail = ""
	r.reload = "maintenance"
	r.acl["work"] = []string{permit("1")}
	saves := r.saves
	wantErr(t, syncACL(c, "edge", 8443), "not known to be this agent's")
	wantErr(t, syncACL(c, "edge", 9000), `reason "maintenance"`)
	c = newTestClient(r)
	if err := syncACL(c, "edge", 8443); err != nil {
		t.Errorf("in sync: %v", err)
	}
	if r.reload != "maintenance" || r.saves != saves || r.configs != 1 {
		t.Errorf("reload %q, %d saves, %d changes", r.reload, r.saves-saves, r.configs)
	}
}

// Nothing is changed unless show reload confirms the reload that would take it back.
func TestSyncACLNeedsScheduledReload(t *testing.T) {
	for name, set := range map[string]func(*fakeRouter){
		"not scheduled":    func(r *fakeRouter) { r.ignore = true },
		"cannot tell":      func(r *fakeRouter) { r.mute = true },
		"connection lost":  func(r *fakeRouter) { r.fail = "reload in" },
		"cannot be saved":  func(r *fakeRouter) { r.fail = "write memory" },
		"not saved":        func(r *fakeRouter) { r.noSave = true },
		"someone's reload": func(r *fakeRouter) { r.reload = "maintenance" },
		"cannot be asked ": func(r *fakeRouter) { r.fail = "show reload" },
	} {
		r := newFakeRouter()
		set(r)
		wantErr(t, syncACL(newTestClient(r), "edge", 8443), "ACL edge not changed")
		if r.configs != 0 {
			t.Errorf("%s: the ACL was changed", name)
		}
	}

	// Unsaved changes: the router asks "Save?" and schedules nothing.
	r := newFakeRouter()
	r.acl["edge"] = []string{permit("80")}
	_, err := newTestClient(r).setReloadTimer(r, 5, "edge")
	wantErr(t, err, "Save?")

	// One that does not take a reason still gets a reload.
	r = newFakeRouter()
	r.noReason = true
	if err := syncACL(newTestClient(r), "edge", 8443); err != nil {
		t.Errorf("without a reason: %v", err)
	}
	r.want(t, "without a reason", "edge", []string{permit("8443")}, []string{permit("8443")}, "")

	// The reload cannot be called off: the change is not saved, and no success reported.
	r = newFakeRouter()
	c := newTestClient(r)
	r.reload = "kscale-acl-edge"
	r.acl["edge"] = []string{permit("8443")}
	c.dial = func() (session, error) { return stuckReload{r}, nil }
	wantErr(t, syncACL(c, "edge", 8443), "still scheduled after reload cancel")
	r.want(t, "cannot be called off", "edge", []string{permit("8443")}, nil, "kscale-acl-edge")
}

// The connection broke right after the reload was scheduled, before any change: the next
// sync calls the reload off, instead of letting the router reload for nothing.
func TestSyncACLCutOffBeforeChange(t *testing.T) {
	r := newFakeRouter()
	c := newTestClient(r)
	r.fail = "reload in"
	wantErr(t, syncACL(c, "edge", 8443), "could not schedule the reload")
	r.want(t, "cut off", "edge", nil, nil, "kscale-acl-edge")
	r.fail = ""
	if err := syncACL(c, "edge", 8443); err != nil {
		t.Error(err)
	}
	r.want(t, "tried again", "edge", []string{permit("8443")}, []string{permit("8443")}, "")
}

// show reload cannot be read once a reload is scheduled: nothing was changed, so the reload
// is called off, and the control plane's retries do not schedule one after the other.
func TestSyncACLUnreadableReload(t *testing.T) {
	r := newFakeRouter()
	c := newTestClient(r)
	r.muteSet = true
	for range maxUnconfirmed {
		wantErr(t, syncACL(c, "edge", 8443), "cannot tell from show reload")
		r.want(t, "unreadable", "edge", nil, nil, "")
	}
	saves := r.saves
	r.fail = "reload in" // not reached any more
	wantErr(t, syncACL(c, "edge", 8443), "times in a row")
	r.want(t, "given up", "edge", nil, nil, "")
	if r.configs != 0 || r.saves != saves {
		t.Errorf("%d changes, %d saves after giving up", r.configs, r.saves-saves)
	}
	// In sync is still a success, and a new agent tries again.
	if err := syncACL(c, "edge"); err != nil {
		t.Errorf("in sync: %v", err)
	}
	r.fail, r.muteSet = "", false
	if err := syncACL(newTestClient(r), "edge", 8443); err != nil {
		t.Error(err)
	}

	// Lost connections count too, until a reload is confirmed.
	r = newFakeRouter()
	c = newTestClient(r)
	r.fail = "reload in"
	wantErr(t, syncACL(c, "edge", 8443), "could not schedule the reload")
	r.fail = ""
	if err := syncACL(c, "edge", 8443); err != nil || c.unconfirmed != 0 {
		t.Errorf("tried again: %v, %d unconfirmed", err, c.unconfirmed)
	}
}

// Classic IOS has no word "reason": it shows that as a part of the reason. The reload is
// recognized all the same. A port that is declared twice does not look half-made.
func TestSyncACLSettlesWithReasonAsText(t *testing.T) {
	r := newFakeRouter()
	r.inReason = true
	c := newTestClient(r)
	r.fail = "show privilege"
	wantErr(t, syncACL(c, "edge", 8443, 8443), "lost the connection")
	r.fail = ""
	r.acl["edge"] = slices.Compact(r.acl["edge"]) // the router keeps one line of each
	if h := c.halfMade["edge"]; !slices.Equal(h.after, r.acl["edge"]) {
		t.Errorf("after = %q, the router has %q", h.after, r.acl["edge"])
	}
	if err := syncACL(c, "edge", 8443); err != nil {
		t.Fatal(err)
	}
	r.want(t, "settled", "edge", []string{permit("8443")}, []string{permit("8443")}, "")
}

// A half-made change whose reload someone called off is not saved for any ACL.
func TestSyncACLNeverSavesHalfMadeChange(t *testing.T) {
	r := newFakeRouter()
	c := newTestClient(r)
	r.cutAfter = 1
	wantErr(t, syncACL(c, "edge", 80, 8443), "was cut off")
	r.cutAfter = 0
	r.reload = ""
	wantErr(t, syncACL(c, "mgmt", 22), "a change of ACL edge was cut off halfway")
	wantErr(t, syncACL(c, "edge", 80, 9000), "a change of ACL edge was cut off halfway")
	r.want(t, "refused", "edge", []string{permit("80")}, nil, "")
	r.acl["edge"] = nil // put back by hand
	if err := syncACL(c, "mgmt", 22); err != nil {
		t.Error(err)
	}
}

// The router says that it refused a line, or did not save, in its output only.
func TestSyncACLReadsRefusals(t *testing.T) {
	r := newFakeRouter()
	c := newTestClient(r)
	r.reject = true
	wantErr(t, syncACL(c, "edge", 80, 8443), "Invalid input")
	r.want(t, "a refused line", "edge", []string{permit("80")}, nil, "kscale-acl-edge")

	r = newFakeRouter()
	c = newTestClient(r)
	r.fail = "show privilege"
	wantErr(t, syncACL(c, "edge", 8443), "lost the connection")
	r.fail, r.noSave = "", true
	for range 2 {
		wantErr(t, syncACL(c, "edge", 8443), "did not answer [OK]")
	}
	r.noSave = false
	if err := syncACL(c, "edge", 8443); err != nil {
		t.Error(err)
	}
	r.want(t, "saved at last", "edge", []string{permit("8443")}, []string{permit("8443")}, "")
}

// The open connection survives a change that keeps every new login out: it is not saved.
func TestSyncACLChecksNewLogin(t *testing.T) {
	r := newFakeRouter()
	r.lockout = true
	wantErr(t, syncACL(newTestClient(r), "edge", 8443), "no new login")
	r.want(t, "locked out", "edge", []string{permit("8443")}, nil, "kscale-acl-edge")
}

// A change of which the router took nothing leaves no reload and can be tried again.
func TestSyncACLNothingTaken(t *testing.T) {
	for name, set := range map[string]func(*fakeRouter, bool){
		"locked":   func(r *fakeRouter, on bool) { r.locked = on },
		"rejected": func(r *fakeRouter, on bool) { r.reject = on },
	} {
		r := newFakeRouter()
		c := newTestClient(r)
		set(r, true)
		wantErr(t, syncACL(c, "edge", 8443), "the router did not take the change")
		r.want(t, name, "edge", nil, nil, "")
		set(r, false)
		if err := syncACL(c, "edge", 8443); err != nil {
			t.Errorf("%s: tried again: %v", name, err)
		}
	}
}

// After the reload took a change back, that ACL holds up no other, also when someone
// edits it by hand later.
func TestSyncACLForgetsHalfMadeAfterReload(t *testing.T) {
	r := newFakeRouter()
	c := newTestClient(r)
	r.cutAfter = 1
	wantErr(t, syncACL(c, "edge", 80, 8443), "was cut off")
	r.cutAfter = 0
	r.reboot(t)
	wantErr(t, syncACL(c, "edge", 80, 8443), "not tried again by itself")
	r.acl["edge"] = []string{permit("9443")}
	if err := syncACL(c, "mgmt", 22); err != nil {
		t.Error(err)
	}
}

// Someone scheduled a reload during the change: it is not called off, nothing is saved.
func TestSyncACLReloadReplaced(t *testing.T) {
	r := newFakeRouter()
	r.theirs = "maintenance"
	wantErr(t, syncACL(newTestClient(r), "edge", 8443), "another reload took the place")
	r.want(t, "replaced", "edge", []string{permit("8443")}, nil, "maintenance")
}

// IOS shows port 53 as "domain": it is there, and is not added again at every sync.
func TestSyncACLNamedPort(t *testing.T) {
	r := newFakeRouter()
	c := newTestClient(r)
	for range 2 {
		if err := syncACL(c, "edge", 53); err != nil {
			t.Fatal(err)
		}
	}
	if r.configs != 1 {
		t.Errorf("%d changes, want 1", r.configs)
	}
}

// stuckReload is a router whose "reload cancel" does nothing.
type stuckReload struct{ *fakeRouter }

func (r stuckReload) SendCommand(cmd string, opts ...util.Option) (*response.Response, error) {
	if cmd == "reload cancel" {
		return &response.Response{}, nil
	}
	return r.fakeRouter.SendCommand(cmd, opts...)
}

// A sync that waited behind another one while a newer one for its ACL arrived is dropped.
func TestSyncACLDropsSuperseded(t *testing.T) {
	c := NewClient("", "", "")
	old := c.arrive("edge")
	other := c.arrive("mgmt")
	if old() || other() {
		t.Error("superseded by nothing")
	}
	if newer := c.arrive("edge"); !old() || newer() || other() {
		t.Error("the older sync of the ACL, and only it, is superseded")
	}

	r := newFakeRouter()
	c.SetVIP(netip.MustParseAddr("203.0.113.10"))
	c.dial = func() (session, error) { return r, nil }
	c.mu.Lock() // a sync under way
	done := make(chan error)
	go func() {
		_, err := c.SyncACL("edge", []*pb.PortInfo{{Port: 80, Protocol: "tcp"}}, false, slog.New(slog.DiscardHandler))
		done <- err
	}()
	for waiting := false; !waiting; time.Sleep(time.Millisecond) {
		c.newestMu.Lock()
		waiting = c.newest["edge"] == 3
		c.newestMu.Unlock()
	}
	c.arrive("edge")
	c.mu.Unlock()
	if err := <-done; err == nil || len(r.acl) != 0 {
		t.Errorf("err = %v, ACL %q", err, r.acl)
	}
}

// SetConnection は、password の無い設定で、今の password を別の host に送らせない。
func TestSetConnection(t *testing.T) {
	type conn struct{ host, user, pass string }
	for _, tc := range []struct {
		name           string
		have, set, end conn
		refused        bool
	}{
		{"first", conn{}, conn{"h1", "u", "p"}, conn{"h1", "u", "p"}, false},
		{"empty keeps", conn{"h1", "u", "p"}, conn{}, conn{"h1", "u", "p"}, false},
		{"same host", conn{"h1", "u", "p"}, conn{"h1", "v", ""}, conn{"h1", "v", "p"}, false},
		{"other host", conn{"h1", "u", "p"}, conn{"h2", "v", ""}, conn{"h1", "u", "p"}, true},
		{"other host with password", conn{"h1", "u", "p"}, conn{"h2", "", "q"}, conn{"h2", "u", "q"}, false},
		{"no password yet", conn{"h1", "u", ""}, conn{"h2", "", ""}, conn{"h2", "u", ""}, false},
		{"password without a host", conn{"", "", "p"}, conn{"h1", "u", ""}, conn{"", "", "p"}, true},
		{"password without a host, replaced", conn{"", "", "p"}, conn{"h1", "u", "q"}, conn{"h1", "u", "q"}, false},
		{"password without a host, user only", conn{"", "", "p"}, conn{"", "u", ""}, conn{"", "u", "p"}, false},
	} {
		c := NewClient(tc.have.host, tc.have.user, tc.have.pass)
		err := c.SetConnection(tc.set.host, tc.set.user, tc.set.pass)
		if got := (conn{c.Host, c.Username, c.Password}); got != tc.end || (err != nil) != tc.refused {
			t.Errorf("%s: %+v, %v; want %+v, refused %v", tc.name, got, err, tc.end, tc.refused)
		}
	}
}

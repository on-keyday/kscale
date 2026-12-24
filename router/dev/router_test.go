package dev

import (
	"errors"
	"log/slog"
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

// fakeRouter runs the commands of SyncACL: the ACL in use, the saved one, and whether a
// reload is scheduled.
type fakeRouter struct {
	acl, saved []string
	reload     bool
	fail       string // the command that breaks the connection (after its effect)
	sent       []string
}

func (r *fakeRouter) SendCommand(cmd string, _ ...util.Option) (*response.Response, error) {
	cmd = strings.TrimSpace(cmd)
	r.sent = append(r.sent, cmd)
	switch {
	case cmd == "write memory":
		r.saved = slices.Clone(r.acl)
	case cmd == "reload cancel":
		r.reload = false
	case strings.HasPrefix(cmd, "reload in"):
		r.reload = true
	}
	if r.fail == cmd {
		return nil, errors.New("connection lost")
	}
	return &response.Response{Result: strings.Join(r.acl, "\n")}, nil
}

func (r *fakeRouter) SendConfigs(lines []string, _ ...util.Option) (*response.MultiResponse, error) {
	for _, l := range lines[1:] {
		if r.fail == l {
			return nil, errors.New("connection lost")
		}
		if gone, ok := strings.CutPrefix(l, "no "); ok {
			r.acl = slices.DeleteFunc(r.acl, func(s string) bool { return s == gone })
		} else {
			r.acl = append(r.acl, l)
		}
	}
	return &response.MultiResponse{}, nil
}

func (r *fakeRouter) Close() error { return nil }

// A sync that lost the connection after it changed the ACL leaves a reload scheduled,
// which takes the change back. The next one finds nothing to change, and must call the
// reload off instead of reporting a success that is undone minutes later.
func TestSyncACLCancelsReloadLeftByFailure(t *testing.T) {
	r := &fakeRouter{fail: "show privilege"}
	c := NewClient("", "", "")
	c.SetVIP([]netip.Addr{netip.MustParseAddr("203.0.113.10")})
	c.dial = func() (session, error) { return r, nil }
	ports := []*pb.PortInfo{{Port: 8443, Protocol: "tcp"}}
	sync := func(dryRun bool) error {
		_, err := c.SyncACL("edge", ports, dryRun, slog.New(slog.DiscardHandler))
		return err
	}
	if err := sync(false); err == nil || !r.reload {
		t.Fatalf("err = %v, reload scheduled = %v", err, r.reload)
	}
	r.fail = ""
	if err := sync(true); err != nil || !r.reload {
		t.Errorf("a dry run: err = %v, reload scheduled = %v; it must change nothing", err, r.reload)
	}
	r.fail = "reload cancel"
	if err := sync(false); err == nil {
		t.Error("the reload could not be called off, and no error says so")
	}
	r.fail, r.reload = "", true
	if err := sync(false); err != nil {
		t.Fatal(err)
	}
	if r.reload || !slices.Equal(r.saved, r.acl) || len(r.acl) != 1 {
		t.Errorf("reload scheduled = %v, saved %q, in use %q", r.reload, r.saved, r.acl)
	}
	r.sent = nil
	if err := sync(false); err != nil || slices.Contains(r.sent, "reload cancel") {
		t.Errorf("in sync: err = %v, sent %q", err, r.sent)
	}
	ports = nil
	if err := sync(false); err != nil || r.reload || len(r.acl) != 0 || len(r.saved) != 0 {
		t.Errorf("closing the port: err = %v, reload scheduled = %v, saved %q, in use %q", err, r.reload, r.saved, r.acl)
	}
}

// A sync cut off halfway leaves part of its lines. The next one completes them, and until
// it has, the saved configuration stays the one from before the first.
func TestSyncACLAfterPartialChange(t *testing.T) {
	const from, to = "permit tcp any host 203.0.113.10 eq 80", "permit tcp any host 203.0.113.10 eq 8443"
	r := &fakeRouter{acl: []string{from}, fail: to}
	c := NewClient("", "", "")
	c.SetVIP([]netip.Addr{netip.MustParseAddr("203.0.113.10")})
	c.dial = func() (session, error) { return r, nil }
	sync := func() error {
		_, err := c.SyncACL("edge", []*pb.PortInfo{{Port: 8443, Protocol: "tcp"}}, false, slog.New(slog.DiscardHandler))
		return err
	}
	for range 2 {
		if err := sync(); err == nil || !r.reload || len(r.acl) != 0 || !slices.Equal(r.saved, []string{from}) {
			t.Fatalf("cut off: err = %v, reload scheduled = %v, saved %q, in use %q", err, r.reload, r.saved, r.acl)
		}
	}
	r.fail = ""
	if err := sync(); err != nil || r.reload || !slices.Equal(r.acl, []string{to}) || !slices.Equal(r.saved, r.acl) {
		t.Errorf("err = %v, reload scheduled = %v, saved %q, in use %q", err, r.reload, r.saved, r.acl)
	}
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

	r := &fakeRouter{}
	c.SetVIP([]netip.Addr{netip.MustParseAddr("203.0.113.10")})
	c.dial = func() (session, error) {
		return r, nil
	}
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

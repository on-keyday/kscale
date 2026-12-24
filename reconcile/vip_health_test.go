package reconcile

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"github.com/on-keyday/kscale/consts"
	"github.com/on-keyday/kscale/dns/control"
	"github.com/on-keyday/kscale/dns/server"
	"github.com/on-keyday/kscale/dpbroker"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
	"github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/rpc"
	"github.com/on-keyday/kscale/service/vip"
)

const (
	vipA, vipB, vipC = "192.0.2.1", "192.0.2.2", "192.0.2.3"
	lb1, lb2         = "s1.l4lb.dp.system.kscale.local", "s2.l4lb.dp.system.kscale.local"
)

// lbFleet is the connected l4lbs and their stats.
type lbFleet struct {
	mu    sync.Mutex
	stats map[string]*pbstat.StatBatch
	now   time.Time
}

func (f *lbFleet) Get(cn string) *pbstat.StatBatch {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.stats[cn]
}

// set has cn report app and vip; vip "" disconnects it.
func (f *lbFleet) set(cn string, app consts.AppStatus, vip string, more ...*pbstat.Stats) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.stats, cn)
	if vip != "" {
		st := uint32(app)
		f.stats[cn] = &pbstat.StatBatch{Stats: append([]*pbstat.Stats{
			{CdnAppRealtime: &pbstat.CdnAppRealtimeStat{Appstat: &st}},
			{CdnAppRealtime: &pbstat.CdnAppRealtimeStat{Vip: &pbstat.StringList{Items: []string{vip}}}},
		}, more...)}
	}
}

func (f *lbFleet) health() *VipHealth {
	h := NewVipHealth(f, dpbroker.New(), slog.New(slog.DiscardHandler))
	h.now = func() time.Time { f.mu.Lock(); defer f.mu.Unlock(); return f.now }
	h.l4lbs = func() (out []string) {
		f.mu.Lock()
		defer f.mu.Unlock()
		for cn := range f.stats {
			out = append(out, cn)
		}
		return out
	}
	return h
}

func newLbFleet() *lbFleet {
	return &lbFleet{stats: map[string]*pbstat.StatBatch{}, now: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
}

type healthSteps struct {
	t       *testing.T
	f       *lbFleet
	h       *VipHealth
	desired []string
}

// after looks at the l4lbs every 5s for d and checks the last split.
func (s *healthSteps) after(d time.Duration, publish, withhold string) {
	s.t.Helper()
	var p, w []string
	for past := time.Duration(0); ; past += 5 * time.Second {
		p, w = s.h.split(s.desired)
		if past >= d {
			break
		}
		s.f.mu.Lock()
		s.f.now = s.f.now.Add(5 * time.Second)
		s.f.mu.Unlock()
	}
	if got := strings.Join(p, " ") + " | " + strings.Join(w, " "); got != publish+" | "+withhold {
		s.t.Fatalf("split = %q, want %q", got, publish+" | "+withhold)
	}
}

const run, stopped = consts.AppStatusRunning, consts.AppStatusStopped

func TestVipHealth(t *testing.T) {
	both := []string{vipA, vipB}
	start := func(t *testing.T, desired ...string) *healthSteps {
		f := newLbFleet()
		return &healthSteps{t, f, f.health(), desired}
	}
	serving := func(t *testing.T) *healthSteps {
		s := start(t, both...)
		s.f.set(lb1, run, vipA)
		s.f.set(lb2, run, vipB)
		s.after(0, "192.0.2.1 192.0.2.2", "")
		return s
	}
	t.Run("one goes and comes back", func(t *testing.T) {
		s := serving(t)
		s.f.set(lb1, stopped, vipA)
		s.after(vipHealthHold-5*time.Second, "192.0.2.1 192.0.2.2", "")
		s.after(5*time.Second, vipB, vipA)
		if why := s.h.Withheld(vipA); !strings.Contains(why, lb1+": not running") || !strings.Contains(why, lb2+": not programmed") {
			t.Errorf("reason = %q", why)
		}
		if why := s.h.Withheld(vipB); why != "" {
			t.Errorf("reason of the served one = %q", why)
		}
		s.f.set(lb1, run, vipA)
		s.after(vipHealthHold-5*time.Second, vipB, vipA)
		if why := s.h.Withheld(vipA); !strings.Contains(why, "served again since 2026-12-01T00:") {
			t.Errorf("reason before the return = %q", why)
		}
		s.after(5*time.Second, "192.0.2.1 192.0.2.2", "")
		if why := s.h.Withheld(vipA); why != "" {
			t.Errorf("reason after the return = %q", why)
		}
	})
	t.Run("a short outage changes nothing", func(t *testing.T) {
		s := serving(t)
		for range 5 {
			s.f.set(lb1, run, "")
			s.after(30*time.Second, "192.0.2.1 192.0.2.2", "")
			s.f.set(lb1, run, vipA)
			s.after(5*time.Second, "192.0.2.1 192.0.2.2", "")
		}
	})
	t.Run("one that flaps stays out", func(t *testing.T) {
		s := serving(t)
		s.f.set(lb1, run, "")
		s.after(vipHealthHold, vipB, vipA)
		for range 5 {
			s.f.set(lb1, run, vipA)
			s.after(30*time.Second, vipB, vipA)
			s.f.set(lb1, run, "")
			s.after(10*time.Second, vipB, vipA)
		}
	})
	t.Run("none is served", func(t *testing.T) {
		s := serving(t)
		s.f.set(lb1, run, "")
		s.f.set(lb2, run, "")
		s.after(time.Hour, "192.0.2.1 192.0.2.2", "")
	})
	t.Run("the last one goes too", func(t *testing.T) {
		s := serving(t)
		s.f.set(lb1, run, "")
		s.after(vipHealthHold, vipB, vipA)
		s.f.set(lb2, run, "")
		s.after(vipHealthHold-5*time.Second, vipB, vipA) // it may be a restart
		s.after(5*time.Second, "192.0.2.1 192.0.2.2", "")
	})
	t.Run("the only one served does not settle first", func(t *testing.T) {
		s := serving(t)
		s.f.set(lb1, run, "")
		s.after(vipHealthHold, vipB, vipA)
		s.f.set(lb2, run, "")
		s.f.set(lb1, run, vipA)
		s.after(0, "192.0.2.1 192.0.2.2", "")
		s.after(vipHealthHold, vipA, vipB)
	})
	t.Run("a new VIP replaces the old one in the balancers", func(t *testing.T) {
		s := start(t, vipA)
		s.f.set(lb1, run, vipA)
		s.after(0, vipA, "")
		s.desired = both
		s.after(0, "192.0.2.1 192.0.2.2", "") // published before a balancer has it
		s.f.set(lb1, run, vipB)
		s.after(vipHealthHold, vipB, vipA)
		s.desired = []string{vipA} // the balancers do not know yet
		s.after(vipHealthHold, vipA, "")
	})
	t.Run("the control plane starts", func(t *testing.T) {
		s := start(t, vipA, vipB, vipC)
		s.after(0, "", "") // nothing is known: neither published nor withdrawn
		s.f.set(lb1, run, vipB)
		s.after(vipHealthHold-5*time.Second, vipB, "")
		s.after(5*time.Second, vipB, "192.0.2.1 192.0.2.3")
	})
	t.Run("the control plane starts without an l4lb", func(t *testing.T) {
		s := start(t, both...)
		s.after(vipHealthHold-5*time.Second, "", "")
		s.after(5*time.Second, "192.0.2.1 192.0.2.2", "")
	})
	t.Run("BGP", func(t *testing.T) {
		s := serving(t)
		session := func(announced ...string) *pbstat.Stats {
			return &pbstat.Stats{Bgp: &pbstat.BgpStat{BgpSession: "connecting", BgpAnnounced: &pbstat.StringList{Items: announced}}}
		}
		s.f.set(lb1, run, vipA, session(vipA+"/32"))
		s.after(vipHealthHold, "192.0.2.1 192.0.2.2", "")
		s.f.set(lb1, run, vipA, session())
		s.after(vipHealthHold, vipB, vipA)
		if why := s.h.Withheld(vipA); !strings.Contains(why, "not announced over BGP (session: connecting)") {
			t.Errorf("reason = %q", why)
		}
	})
	t.Run("IPv6 is not judged and is no substitute", func(t *testing.T) {
		s := start(t, vipA, "2001:db8::1", "not an address")
		s.f.set(lb1, run, "2001:db8::1")
		s.after(time.Hour, "192.0.2.1 2001:db8::1 not an address", "")
	})
}

// dnsNode is a dns node with the built-in server.
type dnsNode struct {
	pb.UnimplementedDnsControlServiceServer
	c *control.Controller
}

func (n *dnsNode) SetVips(ctx context.Context, req *pb.DnsControlServiceSetVipsRequest) (*wkt.Empty, error) {
	parse := func(in []string) (out []netip.Addr) {
		for _, v := range in {
			out = append(out, netip.MustParseAddr(v))
		}
		return out
	}
	return &wkt.Empty{}, n.c.SetVips(ctx, parse(req.Vips), parse(req.Withdrawn))
}

// The answers of a dns node follow the l4lbs; those about the zone itself do not.
func TestDnsAnswersFollowVipHealth(t *testing.T) {
	const zone = "zone.example"
	logger := slog.New(slog.DiscardHandler)
	c := control.New(logger, server.NewServer(logger))
	if err := c.SetDomain(zone, "ns1."+zone+"="+vipA, "ns2."+zone+"="+vipB); err != nil { // on the VIPs' own addresses
		t.Fatal(err)
	}
	var port int
	var err error
	for range 20 { // the server opens UDP and TCP on the same number: another test may take it for TCP
		var l net.PacketConn
		if l, err = net.ListenPacket("udp", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		port = l.LocalAddr().(*net.UDPAddr).Port
		l.Close()
		if err = c.SetPort(uint16(port)); err != nil {
			t.Fatal(err)
		}
		if err = c.Start(t.Context()); err == nil {
			t.Cleanup(func() { c.Stop() })
			break
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := c.SetAcmeToken(zone, "token"); err != nil {
		t.Fatal(err)
	}

	// ask returns the answer and additional sections.
	ask := func(q dns.RR) string {
		m := &dns.Msg{Question: []dns.RR{q}}
		m.ID = 7
		if err := m.Pack(); err != nil {
			t.Fatal(err)
		}
		conn, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := conn.Write(m.Data); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 1500)
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		r := &dns.Msg{Data: buf[:n]}
		if err := r.Unpack(); err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, rr := range slices.Concat(r.Answer, r.Extra) {
			switch rr := rr.(type) {
			case *dns.A:
				out = append(out, rr.A.String())
			case *dns.NS:
				out = append(out, rr.Ns)
			case *dns.TXT:
				out = append(out, rr.Txt...)
			}
		}
		return strings.Join(out, " ")
	}
	hdr := func(name string) dns.Header { return dns.Header{Name: name + ".", Class: dns.ClassINET} }
	const wantNS = "ns1.zone.example. ns2.zone.example. 192.0.2.1 192.0.2.2"
	want := func(when, answer string) {
		t.Helper()
		got := ""
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
			if got = ask(&dns.A{Hdr: hdr(zone)}); got == answer {
				break
			}
		}
		if got != answer {
			t.Fatalf("%s: A = %q, want %q", when, got, answer)
		}
		if got := ask(&dns.NS{Hdr: hdr(zone)}); got != wantNS {
			t.Errorf("%s: NS and glue = %q, want %q", when, got, wantNS)
		}
		if got := ask(&dns.A{Hdr: hdr("ns1." + zone)}); got != vipA {
			t.Errorf("%s: ns1 = %q, want %q", when, got, vipA)
		}
		if got := ask(&dns.TXT{Hdr: hdr("_acme-challenge." + zone)}); got != "token" {
			t.Errorf("%s: TXT = %q, want the token", when, got)
		}
	}

	f, b, store := newLbFleet(), dpbroker.New(), vip.NewStore()
	health := f.health()
	health.now, health.hold, health.tick = time.Now, 100*time.Millisecond, 10*time.Millisecond
	servePeer(t, b, "dns", "s1.dns.dp.system.kscale.local", func(mgr *rpc.RPCManager) { pb.RegisterDnsControlServiceServer(mgr, &dnsNode{c: c}) })
	f.set(lb1, run, vipA)
	f.set(lb2, run, vipB)
	DnsVips(t.Context(), store, health, b, NewStatus(), logger, time.Hour) // not by the retry tick
	h := &vip.Handlers{Store: store, DnsWithheld: health.Withheld}
	for _, v := range []string{vipA, vipB} {
		if _, err := h.Apply(t.Context(), &pbaccess.ResourceVipActionApplyArgsDTO{Vip: v}); err != nil {
			t.Fatal(err)
		}
	}
	withheld := func() string {
		got, err := h.Get(t.Context(), &pbaccess.ResourceVipActionGetArgsDTO{Vip: vipA})
		if err != nil {
			t.Fatal(err)
		}
		return got.DnsWithheld
	}
	want("both served", vipA+" "+vipB)
	f.set(lb1, stopped, vipA)
	want("one l4lb stopped", vipB)
	if got := withheld(); !strings.Contains(got, "not running") {
		t.Errorf("dns_withheld = %q", got)
	}
	// Every apply names all VIPs to the dns nodes again (UpdateVip).
	if err := c.UpdateVip(netip.MustParseAddr(vipA), false); err != nil {
		t.Fatal(err)
	}
	want("after an UpdateVip", vipB)
	f.set(lb1, run, vipA)
	want("it is back", vipA+" "+vipB)
	if got := withheld(); got != "" {
		t.Errorf("dns_withheld = %q after the return", got)
	}
	f.set(lb1, stopped, vipA)
	want("stopped again", vipB)
	f.set(lb2, run, "")
	want("none served", vipA+" "+vipB)
}

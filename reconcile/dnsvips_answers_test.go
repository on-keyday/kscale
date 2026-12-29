package reconcile

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"github.com/on-keyday/kscale/dns/control"
	"github.com/on-keyday/kscale/dns/server"
	"github.com/on-keyday/kscale/dpbroker"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/rpc"
	"github.com/on-keyday/kscale/service/vip"
)

const vipA, vipB = "192.0.2.1", "192.0.2.2"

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

// A dns node answers with the VIP that the nodes hold, at every moment with one; the
// answers about the zone itself do not depend on it.
func TestDnsAnswersWithTheVipInUse(t *testing.T) {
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

	b, store := dpbroker.New(), vip.NewStore()
	servePeer(t, b, "dns", "s1.dns.dp.system.kscale.local", func(mgr *rpc.RPCManager) { pb.RegisterDnsControlServiceServer(mgr, &dnsNode{c: c}) })
	DnsVips(t.Context(), vip.Assigned{Store: store}, b, NewStatus(), logger, time.Hour) // not by the retry tick
	h := &vip.Handlers{Store: store}
	apply := func(v string) {
		t.Helper()
		if _, err := h.Apply(t.Context(), &pbaccess.ResourceVipActionApplyArgsDTO{Vip: v}); err != nil {
			t.Fatal(err)
		}
	}
	apply(vipA)
	want("one VIP", vipA)
	apply(vipB)
	want("another on standby", vipA)
	// An older control plane names every VIP to the dns nodes again.
	if err := c.UpdateVip(netip.MustParseAddr(vipB), false); err != nil {
		t.Fatal(err)
	}
	want("after an UpdateVip", vipA)
	if _, err := h.Delete(t.Context(), &pbaccess.ResourceVipActionDeleteArgsDTO{Vip: vipA}); err != nil {
		t.Fatal(err)
	}
	want("the first one deleted", vipB)
	apply(vipA)
	want("declared again, it is last", vipB)
}

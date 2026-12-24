package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"github.com/on-keyday/kscale/dataplane"
	"github.com/on-keyday/kscale/dns/control"
	"github.com/on-keyday/kscale/dns/server"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	"github.com/on-keyday/kscale/protobuf/wkt"
)

func startAgent(t *testing.T, dir string, after time.Duration) (d *dataplane.Detached, svc *dnsControl, stop func()) {
	t.Helper()
	logger := slog.New(slog.DiscardHandler)
	ctrl := control.New(logger, server.NewServer(logger))
	svc = newDnsControl(ctrl)
	ctx, cancel := context.WithCancel(context.Background())
	d = dataplane.NewDetached(ctx, dataplane.Config{DataDir: dir, App: "dns", Hooks: ctrl, Services: svc.record,
		Restore: dataplane.RestoreConfig{After: after, MaxAge: time.Hour}}, logger)
	t.Cleanup(cancel)
	// Closes the sockets before it returns, which the end of ctx does not; not through
	// StopDataplane, which would record the node as stopped.
	return d, svc, func() { cancel(); ctrl.Stop() }
}

// freePort returns a number the dns server can open for UDP and for TCP: it listens
// both while holding them, and takes another number when TCP is taken. The gap between
// closing them and the server opening them again remains: another test may take the
// number there.
func freePort(t *testing.T) uint32 {
	t.Helper()
	var err error
	for range 20 {
		var u net.PacketConn
		if u, err = net.ListenPacket("udp", ":0"); err != nil {
			t.Fatal(err)
		}
		port := uint32(u.LocalAddr().(*net.UDPAddr).Port)
		var l net.Listener
		if l, err = net.Listen("tcp", fmt.Sprintf(":%d", port)); err != nil {
			u.Close()
			continue // another test has this number for TCP
		}
		l.Close()
		u.Close()
		return port
	}
	t.Fatalf("no port was free for UDP and TCP both: %v", err)
	return 0
}

// lookup asks for name's A records and returns the answers' text.
func lookup(port uint32, name string) (string, error) {
	q := &dns.Msg{}
	q.ID = 7
	q.Question = []dns.RR{&dns.A{Hdr: dns.Header{Name: name + ".", Class: dns.ClassINET}}}
	if err := q.Pack(); err != nil {
		return "", err
	}
	c, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return "", err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(200 * time.Millisecond))
	if _, err := c.Write(q.Data); err != nil {
		return "", err
	}
	buf := make([]byte, 1500)
	n, err := c.Read(buf)
	if err != nil {
		return "", err
	}
	r := &dns.Msg{Data: buf[:n]}
	if err := r.Unpack(); err != nil {
		return "", err
	}
	if len(r.Answer) == 0 {
		return "", fmt.Errorf("no answer")
	}
	var all []string
	for _, rr := range r.Answer {
		all = append(all, rr.String())
	}
	return strings.Join(all, "\n"), nil
}

func waitAnswer(t *testing.T, port uint32, name, want string) {
	t.Helper()
	var got string
	var err error
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if got, err = lookup(port, name); err == nil && strings.Contains(got, want) {
			return
		}
	}
	t.Fatalf("%s at :%d = %q, %v; want %s", name, port, got, err, want)
}

func ok(t *testing.T, _ *wkt.Empty, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestBuiltinAnswersAgainWithoutControlPlane(t *testing.T) {
	dir, ctx := t.TempDir(), t.Context()
	port := freePort(t)
	cfg := &pb.DnsControlServiceApplyConfigRequest{Port: port, Domain: "old.example", Mail: "a@old.example", Nameservers: []string{"ns1.old.example=192.0.2.53"}}

	a, svc, stop := startAgent(t, dir, time.Hour)
	a.Connect()
	e, err := svc.ApplyConfig(ctx, cfg)
	ok(t, e, err)
	for _, vip := range []string{"192.0.2.1", "192.0.2.2"} {
		e, err = a.UpdateVip(ctx, &pb.DataplaneServiceUpdateVipRequest{Vip: vip})
		ok(t, e, err)
	}
	e, err = a.SyncSecret(ctx, &pb.DataplaneServiceSyncSecretRequest{SharedSecret: []byte("0123456789abcdef")})
	ok(t, e, err)
	e, err = a.StartDataplane(ctx, &wkt.Empty{})
	ok(t, e, err)
	// A control plane that connects again pushes the port the server runs on.
	e, err = svc.ApplyConfig(ctx, cfg)
	ok(t, e, err)
	// The built-in server refuses a token; nothing of it may reach the disk.
	if _, err := svc.ApplyConfig(ctx, &pb.DnsControlServiceApplyConfigRequest{ApiToken: "api-token-value", ApiZoneId: "zone-value"}); err == nil {
		t.Fatal("the built-in server took an API token")
	}
	stop()
	if got, err := lookup(port, "old.example"); err == nil {
		t.Fatalf("the first process still answers: %s", got)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "applied.dns.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"api-token-value", "zone-value", "MDEyMzQ1Njc4OWFiY2RlZg"} {
		if strings.Contains(string(raw), s) {
			t.Errorf("%q is in the record:\n%s", s, raw)
		}
	}

	b, svc, _ := startAgent(t, dir, 50*time.Millisecond)
	waitAnswer(t, port, "old.example", "192.0.2.2")
	waitAnswer(t, port, "ns1.old.example", "192.0.2.53")

	// The control plane is back with another port and zone.
	b.Connect()
	next := freePort(t)
	e, err = svc.ApplyConfig(ctx, &pb.DnsControlServiceApplyConfigRequest{Port: next, Domain: "new.example"})
	ok(t, e, err)
	waitAnswer(t, next, "new.example", "192.0.2.2")
	if raw, err := os.ReadFile(filepath.Join(dir, "applied.dns.json")); err != nil || strings.Contains(string(raw), "ns1.old.example") {
		t.Errorf("the record keeps the nameservers of the old domain: %v\n%s", err, raw)
	}
	if got, err := lookup(port, "new.example"); err == nil {
		t.Errorf("the restored port still answers: %s", got)
	}
	if _, err := svc.ApplyConfig(ctx, &pb.DnsControlServiceApplyConfigRequest{Port: port}); err == nil {
		t.Error("a later port change on a running server was accepted")
	}
}

// The zone comes from flags, so the record has none; the control plane that is
// back declares another port.
func TestPortPushAfterARestoreWithoutZone(t *testing.T) {
	dir, ctx := t.TempDir(), t.Context()
	port, next := freePort(t), freePort(t)
	a, svc, stop := startAgent(t, dir, time.Hour)
	flags := func(c *control.Controller) {
		ok(t, nil, c.SetPort(uint16(port)))
		ok(t, nil, c.SetDomain("flag.example"))
	}
	e, err := a.UpdateVip(ctx, &pb.DataplaneServiceUpdateVipRequest{Vip: "192.0.2.1"})
	ok(t, e, err)
	flags(svc.c)
	e, err = a.StartDataplane(ctx, &wkt.Empty{})
	ok(t, e, err)
	stop()

	b, svc, _ := startAgent(t, dir, 200*time.Millisecond)
	flags(svc.c)
	waitAnswer(t, port, "flag.example", "192.0.2.1")
	b.Connect()
	e, err = svc.ApplyConfig(ctx, &pb.DnsControlServiceApplyConfigRequest{Port: next, Domain: "new.example"})
	ok(t, e, err)
	waitAnswer(t, next, "new.example", "192.0.2.1")
}

// The record holds a deleted VIP as an addition too; the full set is what counts.
func TestADeletedVipIsNotRestored(t *testing.T) {
	dir, ctx := t.TempDir(), t.Context()
	port := freePort(t)
	a, svc, stop := startAgent(t, dir, time.Hour)
	a.Connect()
	e, err := svc.ApplyConfig(ctx, &pb.DnsControlServiceApplyConfigRequest{Port: port, Domain: "zone.example"})
	ok(t, e, err)
	for _, vip := range []string{"192.0.2.1", "192.0.2.2"} {
		e, err = a.UpdateVip(ctx, &pb.DataplaneServiceUpdateVipRequest{Vip: vip})
		ok(t, e, err)
	}
	e, err = svc.SetVips(ctx, &pb.DnsControlServiceSetVipsRequest{Vips: []string{"192.0.2.2"}, Withdrawn: []string{"192.0.2.1"}})
	ok(t, e, err)
	// A control plane that has just started and does not know about 192.0.2.1 yet.
	e, err = svc.SetVips(ctx, &pb.DnsControlServiceSetVipsRequest{Vips: []string{"192.0.2.2"}})
	ok(t, e, err)
	e, err = a.StartDataplane(ctx, &wkt.Empty{})
	ok(t, e, err)
	stop()

	startAgent(t, dir, 50*time.Millisecond)
	waitAnswer(t, port, "zone.example", "192.0.2.2")
	if got, err := lookup(port, "zone.example"); err != nil || strings.Contains(got, "192.0.2.1") {
		t.Fatalf("answer = %q, %v; want 192.0.2.2 alone", got, err)
	}
}

// A control plane that lost its VIPs pushes none and withdraws none: the agent goes on
// answering, and a connection that did not last leaves the record as it was.
func TestVipsOutliveAControlPlaneThatLostThem(t *testing.T) {
	dir, ctx := t.TempDir(), t.Context()
	port := freePort(t)
	a, svc, stop := startAgent(t, dir, time.Hour)
	a.Connect()
	e, err := svc.ApplyConfig(ctx, &pb.DnsControlServiceApplyConfigRequest{Port: port, Domain: "zone.example"})
	ok(t, e, err)
	e, err = a.UpdateVip(ctx, &pb.DataplaneServiceUpdateVipRequest{Vip: "192.0.2.1"})
	ok(t, e, err)
	e, err = svc.SetVips(ctx, &pb.DnsControlServiceSetVipsRequest{Vips: []string{"192.0.2.1"}})
	ok(t, e, err)
	e, err = a.StartDataplane(ctx, &wkt.Empty{})
	ok(t, e, err)
	_, disconnect := a.Connect()
	svc.c.ControlPlaneConnected(ctx)
	e, err = svc.SetVips(ctx, &pb.DnsControlServiceSetVipsRequest{})
	ok(t, e, err)
	disconnect()
	waitAnswer(t, port, "zone.example", "192.0.2.1")
	stop()

	// Again, to an agent that has only the record.
	b, svc, stop := startAgent(t, dir, time.Hour)
	_, disconnect = b.Connect()
	e, err = svc.SetVips(ctx, &pb.DnsControlServiceSetVipsRequest{})
	ok(t, e, err)
	disconnect()
	stop()

	startAgent(t, dir, 50*time.Millisecond)
	waitAnswer(t, port, "zone.example", "192.0.2.1")
}

// A config with one wrong field changes nothing, neither what is served nor the record.
func TestAWrongConfigIsNotAppliedInPart(t *testing.T) {
	dir, ctx := t.TempDir(), t.Context()
	port := freePort(t)
	a, svc, stop := startAgent(t, dir, time.Hour)
	a.Connect()
	e, err := a.UpdateVip(ctx, &pb.DataplaneServiceUpdateVipRequest{Vip: "192.0.2.1"})
	ok(t, e, err)
	e, err = svc.ApplyConfig(ctx, &pb.DnsControlServiceApplyConfigRequest{Port: port, Domain: "old.example", Nameservers: []string{"ns1.old.example=192.0.2.53"}})
	ok(t, e, err)
	for _, bad := range []*pb.DnsControlServiceApplyConfigRequest{
		{Port: freePort(t), Domain: "new.example", Nameservers: []string{"ns1.new.example=192.0.2.300"}},
		{Port: freePort(t), Domain: "new..example"},
		{Port: 65536 + port, Domain: "new.example"},
	} {
		if _, err := svc.ApplyConfig(ctx, bad); err == nil {
			t.Errorf("%v was accepted", bad)
		}
	}
	e, err = a.StartDataplane(ctx, &wkt.Empty{}) // a server that runs refuses another port anyway
	ok(t, e, err)
	waitAnswer(t, port, "old.example", "192.0.2.1")
	waitAnswer(t, port, "ns1.old.example", "192.0.2.53")
	stop()

	startAgent(t, dir, 50*time.Millisecond)
	waitAnswer(t, port, "ns1.old.example", "192.0.2.53")
}

// The Cloudflare backend ignores the port and the nameservers, right or wrong.
func TestCloudflareTakesAWrongNameserver(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	svc := newDnsControl(control.New(logger, server.NewCloudflareDNS(logger)))
	e, err := svc.ApplyConfig(t.Context(), &pb.DnsControlServiceApplyConfigRequest{Domain: "example.com", Nameservers: []string{"ns1.example.com=192.0.2.300"}})
	ok(t, e, err)
}

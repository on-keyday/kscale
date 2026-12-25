package dataplane

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	pb "github.com/on-keyday/kscale/protobuf/proto"
	"github.com/on-keyday/kscale/stat"
)

// restoreHooks is a Restorable Hooks that logs every accepted call in order and
// refuses the call named in fail (only once when failOnce).
type restoreHooks struct {
	nopHooks
	calls    []string
	fail     string
	failOnce bool
	noPolicy bool // SetPortRoutes withholds the routes with a source policy
}

func (h *restoreHooks) RestoresAppliedConfig() {}

func (h *restoreHooks) call(name string, args ...any) error {
	if name == h.fail {
		if h.failOnce {
			h.fail = ""
		}
		return errors.New(name + " failed")
	}
	h.calls = append(h.calls, strings.TrimSpace(name+" "+fmt.Sprint(args...)))
	return nil
}

func (h *restoreHooks) Start(context.Context) error { return h.call("Start") }
func (h *restoreHooks) Stop() error                 { return h.call("Stop") }
func (h *restoreHooks) UpdateVip(v netip.Addr, echo bool) error {
	return h.call("UpdateVip", v, " ", echo)
}
func (h *restoreHooks) RemoveVip(v netip.Addr) error { return h.call("RemoveVip", v) }
func (h *restoreHooks) SyncSecret(c SecretConfig) error {
	return h.call("SyncSecret", c.ConfigID, " ", string(c.Key), " ", c.AcceptOnly)
}
func (h *restoreHooks) BindInterface(i string) error { return h.call("BindInterface", i) }
func (h *restoreHooks) UpdateMtu(m uint16) error     { return h.call("UpdateMtu", m) }
func (h *restoreHooks) UpdateDestinations(d []stat.DestEntry) error {
	return h.call("UpdateDestinations", destStrings(d))
}
func (h *restoreHooks) UpdateRemote(d []stat.DestEntry) error {
	return h.call("UpdateRemote", destStrings(d))
}
func (h *restoreHooks) SetPortRoutes(rs []PortRoute, ps []SourcePolicy) error {
	var s []string
	for _, r := range rs {
		s = append(s, fmt.Sprintf("%s/%d->%s", r.Proto, r.Port, r.Dest.IPAddr))
	}
	for _, p := range ps {
		s = append(s, fmt.Sprintf("%s/%d allow%v deny%v", p.Proto, p.Port, p.Allow, p.Deny))
	}
	if err := h.call("SetPortRoutes", s); err != nil {
		return err
	}
	if h.noPolicy && len(ps) > 0 {
		return fmt.Errorf("old lb.o: %w", ErrSourcePolicyWithheld)
	}
	return nil
}
func (h *restoreHooks) SetSourceBlocks(bs []SourceBlock) error {
	var s []string
	for _, b := range bs {
		s = append(s, fmt.Sprintf("%s@%s", b.Prefix, b.Expires.UTC().Format(time.RFC3339)))
	}
	return h.call("SetSourceBlocks", s)
}
func (h *restoreHooks) SetPortFilter(vs []PortFilterVIP) error {
	var s []string
	for _, v := range vs {
		s = append(s, fmt.Sprintf("%s%v", v.VIP, v.Ports))
	}
	return h.call("SetPortFilter", s)
}
func (h *restoreHooks) SetBgpSpeaker(set BgpSpeakerSetting) error {
	if set.Speaker == nil {
		return h.call("SetBgpSpeaker none", set.VIPs)
	}
	sp := set.Speaker
	return h.call("SetBgpSpeaker", fmt.Sprintf("%s %d->%d hold=%d med=%d drain=%v", sp.Peer, sp.LocalAS, sp.PeerAS, sp.HoldTime, sp.MED, sp.Drain), " ", set.VIPs)
}
func (h *restoreHooks) SetBalancerObject(bin, crypto, pin string) error {
	return h.call("SetBalancerObject", filepath.Base(bin), " ", filepath.Base(crypto), " ", pin)
}

func destStrings(ds []stat.DestEntry) []string {
	var s []string
	for _, d := range ds {
		s = append(s, fmt.Sprintf("%d@%s/%s", d.ServerID, d.IPAddr, d.HardwareAddr))
	}
	return s
}

// fakeClock is the injected time source.
type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time { return c.t }

type cpFixture struct {
	dir   string
	clock *fakeClock
	path  string
}

func newCPFixture(t *testing.T) *cpFixture {
	dir := t.TempDir()
	return &cpFixture{dir: dir, clock: &fakeClock{t: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}, path: filepath.Join(dir, "applied.test.json")}
}

// process is one agent process: a checkpoint loaded from disk and a dpService
// over hooks.
func (f *cpFixture) process(hooks Hooks) (*checkpoint, *dpService) {
	logger := slog.New(slog.DiscardHandler)
	cp := newCheckpoint(f.path, hooks.DpType(), nil, f.clock.now, logger)
	return cp, &dpService{hooks: hooks, fileDir: f.dir, notices: newFileNotices(), cp: cp, runCtx: context.Background(), logger: logger}
}

func (f *cpFixture) read(t *testing.T) *AppliedConfig {
	t.Helper()
	ac, err := readCheckpoint(f.path, "test")
	if err != nil || ac == nil {
		t.Fatalf("readCheckpoint = %v, %v", ac, err)
	}
	return ac
}

func (f *cpFixture) raw(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(f.path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

var bg = context.Background()

func bind(t *testing.T, s *dpService, iface string) {
	t.Helper()
	if _, err := s.BindInterface(bg, &pb.DataplaneServiceBindInterfaceRequest{Interface: iface}); err != nil {
		t.Fatal(err)
	}
}

func vip(t *testing.T, s *dpService, v string) {
	t.Helper()
	if _, err := s.UpdateVip(bg, &pb.DataplaneServiceUpdateVipRequest{Vip: v}); err != nil {
		t.Fatal(err)
	}
}

// pushAll drives every recorded handler the way the control plane does.
func pushAll(t *testing.T, s *dpService) {
	t.Helper()
	steps := []func() error{
		func() error {
			_, err := s.BindInterface(bg, &pb.DataplaneServiceBindInterfaceRequest{Interface: "eth1"})
			return err
		},
		func() error { _, err := s.UpdateMtu(bg, &pb.DataplaneServiceUpdateMtuRequest{Mtu: "9000"}); return err },
		func() error {
			_, err := s.SyncSecret(bg, &pb.DataplaneServiceSyncSecretRequest{SharedSecret: []byte("s3cret"), ConfigId: 2})
			return err
		},
		func() error {
			_, err := s.UpdateVip(bg, &pb.DataplaneServiceUpdateVipRequest{Vip: "203.0.113.10", IcmpEcho: true})
			return err
		},
		func() error {
			_, err := s.UpdateVip(bg, &pb.DataplaneServiceUpdateVipRequest{Vip: "2001:db8::10"})
			return err
		},
		func() error {
			_, err := s.UpdateDestinations(bg, &pb.DataplaneServiceUpdateDestinationsRequest{Dests: []*pb.Destination{
				{ServerId: 7, IpAddr: "198.51.100.7", HardwareAddr: []byte{2, 0, 0, 0, 0, 7}},
			}})
			return err
		},
		func() error {
			_, err := s.UpdateRemote(bg, &pb.DataplaneServiceUpdateRemoteRequest{Remotes: []*pb.Destination{
				{ServerId: 8, IpAddr: "198.51.100.8", HardwareAddr: []byte{2, 0, 0, 0, 0, 8}},
			}})
			return err
		},
		func() error {
			_, err := s.SetPortRoutes(bg, &pb.DataplaneServiceSetPortRoutesRequest{Routes: []*pb.PortRoute{
				{Proto: "tcp", Port: 22, Dest: &pb.Destination{IpAddr: "198.51.100.9", HardwareAddr: []byte{2, 0, 0, 0, 0, 9}}},
			}})
			return err
		},
		func() error {
			_, err := s.SetSourceBlocks(bg, &pb.DataplaneServiceSetSourceBlocksRequest{Blocks: []*pb.SourceBlock{
				{Prefix: "203.0.113.0/24", ExpiresUnix: 4102444800},
				{Prefix: "2001:db8:1::/48", ExpiresUnix: 4102444800},
			}})
			return err
		},
		func() error {
			_, err := s.SetPortFilter(bg, &pb.DataplaneServiceSetPortFilterRequest{Vips: []*pb.PortFilterVip{
				{Vip: "203.0.113.10", Ports: []*pb.PortFilterPort{{Proto: "tcp", Port: 443}, {Proto: "udp", Port: 443}}},
				{Vip: "2001:db8::10"},
			}})
			return err
		},
		func() error {
			_, err := s.SetBalancerObject(bg, &pb.DataplaneServiceSetBalancerObjectRequest{Object: "lb.o", CryptoObject: "crypto.o", PinDir: "/pin"})
			return err
		},
		func() error {
			_, err := s.SetBgpSpeaker(bg, &pb.DataplaneServiceSetBgpSpeakerRequest{
				Speaker: &pb.BgpSpeaker{Peer: "198.51.100.1", LocalAs: 64497, PeerAs: 64496, Med: 10},
				Vips:    []string{"203.0.113.10", "2001:db8::10"},
			})
			return err
		},
		func() error { _, err := s.StartDataplane(bg, nil); return err },
	}
	for i, step := range steps {
		if err := step(); err != nil {
			t.Fatalf("push %d: %v", i, err)
		}
	}
}

// wantReplay is the replay order of pushAll's config, Start last.
var wantReplay = []string{
	"BindInterface eth1",
	"UpdateMtu 9000",
	"SyncSecret 2 s3cret false",
	"UpdateVip 203.0.113.10 true",
	"UpdateVip 2001:db8::10 false",
	"UpdateDestinations [7@198.51.100.7/02:00:00:00:00:07]",
	"UpdateRemote [8@198.51.100.8/02:00:00:00:00:08]",
	"SetPortRoutes [tcp/22->198.51.100.9]",
	"SetSourceBlocks [203.0.113.0/24@2100-01-01T00:00:00Z 2001:db8:1::/48@2100-01-01T00:00:00Z]",
	// A VIP listed with no port (filtered, nothing allowed) survives as such.
	"SetPortFilter [203.0.113.10[{tcp 443} {udp 443}] 2001:db8::10[]]",
	"SetBalancerObject lb.o crypto.o /pin",
	"SetBgpSpeaker 198.51.100.1:179 64497->64496 hold=0 med=10 drain=false [203.0.113.10 2001:db8::10]",
	"Start",
}

// confirmedProcess is a process whose connection got pushAll and settled: the
// checkpoint a later process starts from.
func (f *cpFixture) confirmedProcess(t *testing.T) {
	t.Helper()
	cp, s := f.process(&restoreHooks{})
	gen := cp.markConnected()
	pushAll(t, s)
	cp.settle(gen)
}

func fired() <-chan time.Time {
	ch := make(chan time.Time, 1)
	ch <- time.Time{}
	return ch
}

const week = 7 * 24 * time.Hour

func (f *cpFixture) restore(cp *checkpoint, hooks Hooks) bool {
	return cp.waitAndRestore(bg, fired(), fired, week, func(ac *AppliedConfig) error {
		return restoreOrder(bg, hooks, f.dir, nil, nil, ac)
	})
}

// TestCheckpointFilteredRoutes: a route with a source policy is restored with it. An
// agent from before source policies reads port_routes alone, so that has only the
// routes without one. A later push without policies leaves no old one behind. A set of
// which the balancer withholds a part succeeds, says so to the control plane, and is recorded: the
// set before it has the port open.
func TestCheckpointFilteredRoutes(t *testing.T) {
	f := newCPFixture(t)
	hooks := &restoreHooks{}
	cp, s := f.process(hooks)
	gen := cp.markConnected()
	pushAll(t, s)
	dest := func(ip string) *pb.Destination {
		return &pb.Destination{IpAddr: ip, HardwareAddr: []byte{2, 0, 0, 0, 0, 9}}
	}
	req := &pb.DataplaneServiceSetFilteredPortRoutesRequest{
		Routes: []*pb.PortRoute{{Proto: "tcp", Port: 22, Dest: dest("198.51.100.9")}, {Proto: "tcp", Port: 8443, Dest: dest("198.51.100.10")}},
		Policies: []*pb.PortSourcePolicy{
			{Proto: "tcp", Port: 8443, Allow: []string{"203.0.113.0/24"}, Deny: []string{"203.0.113.9/32", "2001:db8::/48"}},
			{Proto: "udp", Port: 9443, Deny: []string{"198.51.100.0/24"}}, // no node of its route resolved
		},
	}
	if resp, err := s.SetFilteredPortRoutes(bg, req); err != nil || resp.Withheld != "" {
		t.Fatalf("%+v, %v", resp, err)
	}
	cp.settle(gen)
	got := f.read(t)
	if len(*got.PortRoutes) != 1 || (*got.PortRoutes)[0].Port != 22 {
		t.Fatalf("port_routes = %+v, want the open route only", *got.PortRoutes)
	}
	replay := func() string {
		t.Helper()
		h := &restoreHooks{}
		cp, _ := f.process(h)
		if !f.restore(cp, h) {
			t.Fatal("not restored")
		}
		for _, c := range h.calls {
			if strings.HasPrefix(c, "SetPortRoutes") {
				return c
			}
		}
		return ""
	}
	want := "SetPortRoutes [tcp/22->198.51.100.9 tcp/8443->198.51.100.10" +
		" tcp/8443 allow[203.0.113.0/24] deny[203.0.113.9/32 2001:db8::/48] udp/9443 allow[] deny[198.51.100.0/24]]"
	if got := replay(); got != want {
		t.Fatalf("replayed %q\nwant %q", got, want)
	}

	for _, bad := range []*pb.PortSourcePolicy{
		{Proto: "tcp", Port: 0, Allow: []string{"203.0.113.0/24"}},
		{Proto: "tcp", Port: 22, Allow: []string{"203.0.113.0"}},
		{Proto: "tcp", Port: 22, Deny: []string{""}},
	} {
		if _, err := s.SetFilteredPortRoutes(bg, &pb.DataplaneServiceSetFilteredPortRoutesRequest{Policies: []*pb.PortSourcePolicy{bad}}); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
	if _, err := s.SetPortRoutes(bg, &pb.DataplaneServiceSetPortRoutesRequest{Routes: req.Routes}); err != nil {
		t.Fatal(err)
	}
	if got := f.read(t); got.FilteredRoutes != nil || len(*got.PortRoutes) != 2 {
		t.Fatalf("after a push without policies: %+v, %+v", got.PortRoutes, got.FilteredRoutes)
	}
	hooks.noPolicy = true
	if resp, err := s.SetFilteredPortRoutes(bg, req); err != nil || !strings.Contains(resp.Withheld, "old lb.o") || !resp.Closed {
		t.Fatalf("withheld: %+v, %v; want a success that says so", resp, err)
	}
	if got := replay(); got != want {
		t.Fatalf("after a withheld push: replayed %q\nwant %q", got, want)
	}
}

// TestCheckpointKeepsIncompleteRoutes: for a port of which the control plane does not know
// every node yet, a push leaves the destinations the agent had, in the same process and
// after its restart, up to Keep; the next complete push takes them away.
func TestCheckpointKeepsIncompleteRoutes(t *testing.T) {
	f := newCPFixture(t)
	hooks := &restoreHooks{}
	cp, s := f.process(hooks)
	gen := cp.markConnected()
	route := func(port uint32, ip string) *pb.PortRoute {
		return &pb.PortRoute{Proto: "tcp", Port: port, Dest: &pb.Destination{IpAddr: ip, HardwareAddr: []byte{2, 0, 0, 0, 0, 9}}}
	}
	policy := []*pb.PortSourcePolicy{{Proto: "tcp", Port: 8443, Allow: []string{"203.0.113.0/24"}}}
	full := &pb.DataplaneServiceSetFilteredPortRoutesRequest{Policies: policy, Routes: []*pb.PortRoute{
		route(22, "198.51.100.1"), route(22, "198.51.100.2"), route(22, "198.51.100.3"), route(80, "198.51.100.1"),
		route(8443, "198.51.100.2"), route(9000, "0.0.0.0"), // closed for an agent of before
	}}
	push := func(s *dpService, h *restoreHooks, req *pb.DataplaneServiceSetFilteredPortRoutesRequest) string {
		t.Helper()
		if _, err := s.SetFilteredPortRoutes(bg, req); err != nil {
			t.Fatal(err)
		}
		return h.calls[len(h.calls)-1]
	}
	push(s, hooks, full)
	cp.settle(gen)
	partial := func(keep uint32) *pb.DataplaneServiceSetFilteredPortRoutesRequest {
		return &pb.DataplaneServiceSetFilteredPortRoutesRequest{Policies: policy, Routes: []*pb.PortRoute{route(22, "198.51.100.2")},
			Incomplete: []*pb.IncompletePort{{Proto: "tcp", Port: 22, Keep: keep}, {Proto: "tcp", Port: 8443, Keep: 16}, {Proto: "tcp", Port: 9000, Keep: 16}, {Proto: "udp", Port: 22, Keep: 16}}}
	}
	// tcp/80 is not declared any more.
	const kept = "SetPortRoutes [tcp/22->198.51.100.2 tcp/22->198.51.100.1 tcp/22->198.51.100.3 tcp/8443->198.51.100.2 tcp/8443 allow[203.0.113.0/24] deny[]]"

	restarted := &restoreHooks{}
	cp2, s2 := f.process(restarted)
	cp2.markConnected()
	if got := push(s2, restarted, partial(15)); got != kept {
		t.Fatalf("after a restart of the agent: %q\nwant %q", got, kept)
	}
	if got := push(s, hooks, partial(15)); got != kept {
		t.Fatalf("same process: %q\nwant %q", got, kept)
	}
	if got := f.read(t); len(*got.PortRoutes) != 3 || len(got.FilteredRoutes.Routes) != 1 {
		t.Fatalf("recorded %+v, %+v", got.PortRoutes, got.FilteredRoutes)
	}
	if got := push(s, hooks, partial(1)); !strings.HasPrefix(got, "SetPortRoutes [tcp/22->198.51.100.2 tcp/22->198.51.100.1 tcp/8443->") {
		t.Fatalf("with room for one: %q", got)
	}
	down := partial(15)
	down.Incomplete[0].Drop = []string{"198.51.100.1"}
	push(s, hooks, full)
	if got := push(s, hooks, down); !strings.HasPrefix(got, "SetPortRoutes [tcp/22->198.51.100.2 tcp/22->198.51.100.3 tcp/8443->") {
		t.Fatalf("with a node known to be down: %q", got)
	}
	// Of the destinations whose node was told, only those on a node that is waited for stay:
	// .1 is on one that is not declared any more, .3 on one that has another address now
	// (and is waited for by no one). .4 was recorded without its node.
	named := func(ip, node string) *pb.PortRoute { r := route(22, ip); r.Node = node; return r }
	hadNodes := &pb.DataplaneServiceSetFilteredPortRoutesRequest{Policies: policy, Routes: []*pb.PortRoute{
		named("198.51.100.1", "g1"), named("198.51.100.2", "g2"), named("198.51.100.3", "g3"), route(22, "198.51.100.4"), named("198.51.100.5", "g5")}}
	waits := partial(15)
	waits.Incomplete[0].Nodes = []string{"g5"}
	const waited = "SetPortRoutes [tcp/22->198.51.100.2 tcp/22->198.51.100.4 tcp/22->198.51.100.5 tcp/8443 allow"
	push(s, hooks, hadNodes)
	again := &restoreHooks{}
	cp3, s3 := f.process(again)
	cp3.markConnected()
	for range 2 { // what was kept keeps its node
		if got := push(s3, again, waits); !strings.HasPrefix(got, waited) {
			t.Fatalf("after a restart, waiting for g5: %q", got)
		}
	}
	push(s, hooks, hadNodes)
	if got := push(s, hooks, waits); !strings.HasPrefix(got, waited) {
		t.Fatalf("waiting for g5: %q", got)
	}
	if got := push(s, hooks, partial(15)); !strings.HasPrefix(got, waited) {
		t.Fatalf("a control plane that names no node: %q", got)
	}
	done := partial(0)
	done.Incomplete = nil
	const only = "SetPortRoutes [tcp/22->198.51.100.2 tcp/8443 allow[203.0.113.0/24] deny[]]"
	if got := push(s, hooks, done); got != only {
		t.Fatalf("after the hold: %q\nwant %q", got, only)
	}

	// A checkpoint too old to be restored keeps nothing.
	cp, s = f.process(hooks)
	cp.markConnected()
	push(s, hooks, full)
	cp.maxAge = week
	f.clock.t = f.clock.t.Add(2 * week)
	if got := push(s, hooks, partial(15)); got != only {
		t.Fatalf("too old: %q\nwant %q", got, only)
	}
}

func TestCheckpointRecordsEveryHandlerAndRoundTrips(t *testing.T) {
	f := newCPFixture(t)
	cp, s := f.process(&restoreHooks{})
	cp.markConnected()
	pushAll(t, s)

	fi, err := os.Stat(f.path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("checkpoint mode = %v, want 0600", fi.Mode().Perm())
	}
	got := f.read(t)
	if !reflect.DeepEqual(*got, cp.cur) {
		t.Fatalf("round trip:\n got %+v\nwant %+v", *got, cp.cur)
	}
	if got.Run != runRunning || *got.Interface != "eth1" || *got.MTU != 9000 || got.Secret != nil ||
		len(got.Secrets) != 1 || got.Secrets[0].ConfigID != 2 || string(got.Secrets[0].Key) != "s3cret" || got.Secrets[0].AcceptOnly ||
		len(got.Vips) != 2 || len(*got.Dests) != 1 || len(*got.Remotes) != 1 || len(*got.PortRoutes) != 1 ||
		got.BalancerObject.Object != "lb.o" {
		t.Fatalf("checkpoint content = %+v", got)
	}

	if _, err := s.StopDataplane(bg, nil); err != nil {
		t.Fatal(err)
	}
	if got := f.read(t); got.Run != runStopped {
		t.Fatalf("run after Stop = %q, want %q", got.Run, runStopped)
	}
}

func TestCheckpointWritesOnlyOnChange(t *testing.T) {
	f := newCPFixture(t)
	cp, s := f.process(&restoreHooks{})
	cp.markConnected()
	bind(t, s, "eth1")
	first := f.raw(t)
	f.clock.t = f.clock.t.Add(time.Hour)
	bind(t, s, "eth1")
	if !bytes.Equal(first, f.raw(t)) {
		t.Fatal("an identical push rewrote the checkpoint")
	}
}

func TestCheckpointFailedHandlerLeavesItUnchanged(t *testing.T) {
	f := newCPFixture(t)
	h := &restoreHooks{}
	cp, s := f.process(h)
	cp.markConnected()
	pushAll(t, s)
	before := f.raw(t)

	h.fail = "UpdateVip"
	if _, err := s.UpdateVip(bg, &pb.DataplaneServiceUpdateVipRequest{Vip: "203.0.113.99"}); err == nil {
		t.Fatal("UpdateVip succeeded, want the hook's error")
	}
	h.fail = "Stop"
	if _, err := s.StopDataplane(bg, nil); err == nil {
		t.Fatal("StopDataplane succeeded, want the hook's error")
	}
	if after := f.raw(t); !bytes.Equal(before, after) {
		t.Fatalf("failed handlers changed the checkpoint:\n%s\n->\n%s", before, after)
	}
}

// A deleted VIP leaves the checkpoint at once, not only when a later connection settles.
// One that the node failed to remove stays, as it is still served.
func TestCheckpointRemoveVips(t *testing.T) {
	f := newCPFixture(t)
	h := &restoreHooks{}
	cp, s := f.process(h)
	gen := cp.markConnected()
	pushAll(t, s)
	vips := func() string {
		t.Helper()
		ac, err := readCheckpoint(f.path, h.DpType())
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, v := range ac.Vips {
			out = append(out, v.Vip.String())
		}
		return strings.Join(out, " ")
	}
	remove := func(vips ...string) error {
		_, err := s.RemoveVips(bg, &pb.DataplaneServiceRemoveVipsRequest{Vips: vips})
		return err
	}
	if err := remove("203.0.113.10", "nonsense"); err == nil || vips() != "203.0.113.10 2001:db8::10" {
		t.Fatalf("invalid request: error %v, checkpoint %q", err, vips())
	}
	h.fail, h.failOnce = "RemoveVip", true
	if err := remove("203.0.113.10", "2001:db8::10"); err == nil || vips() != "203.0.113.10" {
		t.Fatalf("first one refused: error %v, checkpoint %q; want an error and the refused one", err, vips())
	}
	cp.settle(gen)
	if vips() != "203.0.113.10" {
		t.Fatalf("settled: checkpoint %q, want the refused one", vips())
	}
	if err := remove("203.0.113.10", "203.0.113.77"); err != nil || vips() != "" {
		t.Fatalf("again: error %v, checkpoint %q; want none", err, vips())
	}

	next := &restoreHooks{}
	cp, _ = f.process(next)
	if !f.restore(cp, next) {
		t.Fatal("not restored")
	}
	if slices.ContainsFunc(next.calls, func(c string) bool { return strings.HasPrefix(c, "UpdateVip") }) {
		t.Fatalf("replayed a deleted VIP: %q", next.calls)
	}
}

func TestRestoreReplaysInOrderWhenCPStaysAway(t *testing.T) {
	f := newCPFixture(t)
	f.confirmedProcess(t)
	saved := f.raw(t)

	// Next process (a reboot): the control plane never connects.
	f.clock.t = f.clock.t.Add(48 * time.Hour)
	h := &restoreHooks{}
	cp, _ := f.process(h)
	if !f.restore(cp, h) {
		t.Fatal("not restored")
	}
	if !reflect.DeepEqual(h.calls, wantReplay) {
		t.Fatalf("replay:\n got %q\nwant %q", h.calls, wantReplay)
	}
	// Restoring does not re-stamp the checkpoint: its age still counts from the
	// last control-plane confirmation.
	if !bytes.Equal(saved, f.raw(t)) {
		t.Fatal("restore rewrote the checkpoint")
	}
}

func TestRestoreDoesNotStartAStoppedNode(t *testing.T) {
	f := newCPFixture(t)
	cp, s := f.process(&restoreHooks{})
	gen := cp.markConnected()
	pushAll(t, s)
	if _, err := s.StopDataplane(bg, nil); err != nil {
		t.Fatal(err)
	}
	cp.settle(gen)

	h := &restoreHooks{}
	next, _ := f.process(h)
	if !f.restore(next, h) {
		t.Fatal("not restored")
	}
	if want := wantReplay[:len(wantReplay)-1]; !reflect.DeepEqual(h.calls, want) {
		t.Fatalf("replay:\n got %q\nwant %q", h.calls, want)
	}
}

// A failing step stops the replay before Start; the restore is retried and then
// starts the whole config.
func TestRestoreRetriesAndNeverStartsAPartialConfig(t *testing.T) {
	f := newCPFixture(t)
	f.confirmedProcess(t)
	h := &restoreHooks{fail: "UpdateDestinations", failOnce: true}
	cp, _ := f.process(h)
	if !f.restore(cp, h) {
		t.Fatal("not restored after the retry")
	}
	firstAttempt := wantReplay[:5] // up to the VIPs; UpdateDestinations failed
	want := append(append([]string{}, firstAttempt...), wantReplay...)
	if !reflect.DeepEqual(h.calls, want) {
		t.Fatalf("calls:\n got %q\nwant %q", h.calls, want)
	}
}

func TestNoRestoreOnceAConnectionSettled(t *testing.T) {
	f := newCPFixture(t)
	f.confirmedProcess(t)

	h := &restoreHooks{}
	cp, _ := f.process(h)
	gen := cp.markConnected()
	cp.settle(gen) // the control plane connected and stayed: it is in charge
	cp.markDisconnected(gen)
	if f.restore(cp, h) {
		t.Fatal("restored after a settled connection")
	}
	if len(h.calls) != 0 {
		t.Fatalf("hooks called: %q", h.calls)
	}
}

// The restore waits while a connection is up but not settled, restores once it
// drops, and gives up once one settles or the control plane started the node.
func TestRestoreStep(t *testing.T) {
	f := newCPFixture(t)
	cp, s := f.process(&restoreHooks{})
	if got := cp.restoreStepLocked(); got != stepRestore {
		t.Fatalf("no connection: step %d, want restore", got)
	}
	gen := cp.markConnected()
	if got := cp.restoreStepLocked(); got != stepWait {
		t.Fatalf("unsettled connection: step %d, want wait", got)
	}
	cp.markDisconnected(gen)
	if got := cp.restoreStepLocked(); got != stepRestore {
		t.Fatalf("dropped connection: step %d, want restore", got)
	}
	gen = cp.markConnected()
	if _, err := s.StartDataplane(bg, nil); err != nil {
		t.Fatal(err)
	}
	cp.markDisconnected(gen)
	if got := cp.restoreStepLocked(); got != stepGiveUp {
		t.Fatalf("started by the control plane: step %d, want give up", got)
	}

	other, _ := f.process(&restoreHooks{})
	gen = other.markConnected()
	other.settle(gen)
	other.markDisconnected(gen)
	if got := other.restoreStepLocked(); got != stepGiveUp {
		t.Fatalf("after a settled connection: step %d, want give up", got)
	}
}

// A connection generation that ended does not disconnect a newer one.
func TestStaleDisconnectIsIgnored(t *testing.T) {
	f := newCPFixture(t)
	cp, _ := f.process(&restoreHooks{})
	old := cp.markConnected()
	cp.markConnected()
	cp.markDisconnected(old)
	if got := cp.restoreStepLocked(); got != stepWait {
		t.Fatalf("step %d, want wait (the newer connection is up)", got)
	}
}

// One refused VIP keeps every applied VIP at settle, even when another VIP's
// push succeeds after it.
func TestRefusedVipKeepsTheAppliedVips(t *testing.T) {
	f := newCPFixture(t)
	f.confirmedProcess(t)
	h := &restoreHooks{}
	cp, s := f.process(h)
	if !f.restore(cp, h) {
		t.Fatal("not restored")
	}
	gen := cp.markConnected()
	h.fail = "UpdateVip"
	if _, err := s.UpdateVip(bg, &pb.DataplaneServiceUpdateVipRequest{Vip: "203.0.113.30"}); err == nil {
		t.Fatal("UpdateVip succeeded")
	}
	h.fail = ""
	vip(t, s, "2001:db8::30")
	cp.settle(gen)
	var got []string
	for _, v := range f.read(t).Vips {
		got = append(got, v.Vip.String())
	}
	if want := []string{"203.0.113.10", "2001:db8::10", "2001:db8::30"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("vips = %q, want %q", got, want)
	}
}

// A connection that drops before settling neither wipes the checkpoint with its
// partial pushes nor prevents the restore; what it pushed is merged in.
func TestBriefConnectionKeepsTheCheckpointAndTheRestore(t *testing.T) {
	f := newCPFixture(t)
	f.confirmedProcess(t)
	savedAt := f.read(t).SavedAt

	h := &restoreHooks{}
	cp, s := f.process(h)
	gen := cp.markConnected()
	f.clock.t = f.clock.t.Add(time.Hour)
	bind(t, s, "eth2") // the CP's interface changed while this node was down
	cp.markDisconnected(gen)

	got := f.read(t)
	if got.Run != runRunning || len(got.Secrets) != 1 || len(got.Vips) != 2 || *got.Interface != "eth2" {
		t.Fatalf("checkpoint after a brief connection = %+v", got)
	}
	if !got.SavedAt.Equal(savedAt) {
		t.Fatalf("unsettled push moved saved_at %s -> %s", savedAt, got.SavedAt)
	}
	h.calls = nil
	if !f.restore(cp, h) {
		t.Fatal("not restored after the connection dropped")
	}
	if want := append([]string{"BindInterface eth2"}, wantReplay[1:]...); !reflect.DeepEqual(h.calls, want) {
		t.Fatalf("replay:\n got %q\nwant %q", h.calls, want)
	}
}

// After a restore, the settled connection's pushes become the checkpoint:
// values the control plane no longer pushes drop out, and a refused push keeps
// what is applied.
func TestSettleRebasesOntoTheControlPlane(t *testing.T) {
	f := newCPFixture(t)
	f.confirmedProcess(t)

	h := &restoreHooks{}
	cp, s := f.process(h)
	if !f.restore(cp, h) {
		t.Fatal("not restored")
	}
	gen := cp.markConnected()
	h.fail = "BindInterface"
	if _, err := s.BindInterface(bg, &pb.DataplaneServiceBindInterfaceRequest{Interface: "eth2"}); err == nil {
		t.Fatal("BindInterface succeeded")
	}
	h.fail = ""
	vip(t, s, "203.0.113.10")
	f.clock.t = f.clock.t.Add(time.Minute)
	cp.settle(gen)

	got := f.read(t)
	if got.Interface == nil || *got.Interface != "eth1" {
		t.Fatalf("interface = %v, want the applied eth1 kept", got.Interface)
	}
	if len(got.Vips) != 1 || got.Vips[0].Vip != netip.MustParseAddr("203.0.113.10") {
		t.Fatalf("vips = %v, want only the re-pushed one", got.Vips)
	}
	if got.Secret != nil || got.Dests != nil || got.BalancerObject != nil || got.MTU != nil {
		t.Fatalf("values the control plane did not push survived: %+v", got)
	}
	if got.Run != runRunning {
		t.Fatalf("run = %q, want running (this process started)", got.Run)
	}
	if !got.SavedAt.Equal(f.clock.t) {
		t.Fatalf("saved_at = %s, want the settle time %s", got.SavedAt, f.clock.t)
	}
}

// A process the control plane never started records no run state at settle, so
// an old "running" does not survive a control plane that wants the node stopped.
func TestSettleTakesTheRunStateOfThisProcess(t *testing.T) {
	f := newCPFixture(t)
	f.confirmedProcess(t)
	cp, s := f.process(&restoreHooks{})
	gen := cp.markConnected()
	bind(t, s, "eth1")
	cp.settle(gen)
	if got := f.read(t); got.Run != "" {
		t.Fatalf("run = %q, want none", got.Run)
	}
}

func TestSettleWithNothingPushedRemovesTheCheckpoint(t *testing.T) {
	f := newCPFixture(t)
	f.confirmedProcess(t)
	cp, _ := f.process(&restoreHooks{})
	gen := cp.markConnected()
	cp.settle(gen)
	if _, err := os.Stat(f.path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("checkpoint after an empty settled connection: %v", err)
	}
}

func TestNoRestoreFromAnUnusableCheckpoint(t *testing.T) {
	edit := func(t *testing.T, f *cpFixture, from, to string) {
		data := f.raw(t)
		if !bytes.Contains(data, []byte(from)) {
			t.Fatalf("%q not in the checkpoint", from)
		}
		data = bytes.Replace(data, []byte(from), []byte(to), 1)
		if err := os.WriteFile(f.path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cases := map[string]func(t *testing.T, f *cpFixture){
		"too old": func(t *testing.T, f *cpFixture) {
			f.confirmedProcess(t)
			f.clock.t = f.clock.t.Add(8 * 24 * time.Hour)
		},
		"far in the future": func(t *testing.T, f *cpFixture) {
			f.confirmedProcess(t)
			f.clock.t = f.clock.t.Add(-8 * 24 * time.Hour)
		},
		"corrupt": func(t *testing.T, f *cpFixture) {
			if err := os.WriteFile(f.path, []byte(`{"version":1,"dp_type":"test","saved_at":`), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"other dp type": func(t *testing.T, f *cpFixture) {
			f.confirmedProcess(t)
			edit(t, f, `"dp_type": "test"`, `"dp_type": "popcache"`)
		},
		"object outside the file store": func(t *testing.T, f *cpFixture) {
			f.confirmedProcess(t)
			edit(t, f, `"object": "lb.o"`, `"object": "../evil.o"`)
		},
		"readable by others": func(t *testing.T, f *cpFixture) {
			f.confirmedProcess(t)
			if err := os.Chmod(f.path, 0o644); err != nil {
				t.Fatal(err)
			}
		},
		"missing": func(t *testing.T, f *cpFixture) {},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			f := newCPFixture(t)
			setup(t, f)
			h := &restoreHooks{}
			cp, _ := f.process(h)
			if f.restore(cp, h) {
				t.Fatal("restored")
			}
			if len(h.calls) != 0 {
				t.Fatalf("hooks called: %q", h.calls)
			}
		})
	}
}

func TestRefreshMovesSavedAtOnlyWhenSettled(t *testing.T) {
	f := newCPFixture(t)
	cp, s := f.process(&restoreHooks{})
	gen := cp.markConnected()
	pushAll(t, s)
	f.clock.t = f.clock.t.Add(6 * 24 * time.Hour)
	before := f.raw(t)
	cp.refresh(gen) // not settled yet: no confirmation
	if !bytes.Equal(before, f.raw(t)) {
		t.Fatal("refresh before settle rewrote the checkpoint")
	}
	cp.settle(gen)
	f.clock.t = f.clock.t.Add(6 * 24 * time.Hour)
	cp.refresh(gen) // still connected and settled: the content is confirmed again
	f.clock.t = f.clock.t.Add(6 * 24 * time.Hour)
	h := &restoreHooks{}
	next, _ := f.process(h)
	if !f.restore(next, h) {
		t.Fatal("a refreshed checkpoint aged out")
	}
}

func TestStartCheckpointOptInAndDisable(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	ctx, cancel := context.WithCancel(bg)
	defer cancel()
	dir := t.TempDir()
	cfg := Config{DataDir: dir, App: "test", Restore: RestoreConfig{After: time.Hour}}
	objects := NewObjectManager(filepath.Join(dir, "objects"), nil, logger)
	path := CheckpointPath(cfg)
	tmp := filepath.Join(dir, ".applied.test.json.tmp-123")
	for _, p := range []string{path, tmp} {
		if err := os.WriteFile(p, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	cfg.Hooks = nopHooks{} // not Restorable: nothing recorded, no file touched
	if cp := startCheckpoint(ctx, cfg, dir, objects, logger); cp != nil {
		t.Fatal("checkpoint for Hooks without Restorable")
	}
	for _, p := range []string{path, tmp} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("non-Restorable agent touched %s: %v", p, err)
		}
	}

	cfg.Hooks = &restoreHooks{}
	if cp := startCheckpoint(ctx, cfg, dir, objects, logger); cp == nil {
		t.Fatal("no checkpoint for Restorable Hooks")
	}
	if _, err := os.Stat(tmp); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a crashed write's temp file survived: %v", err)
	}

	cfg.Restore.After = 0 // disabled: no checkpoint, and the secret is not left at rest
	if cp := startCheckpoint(ctx, cfg, dir, objects, logger); cp != nil {
		t.Fatal("checkpoint while disabled")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("disabled restore left the checkpoint: %v", err)
	}
}

func TestNonRestorableServiceCallsHooksDirectly(t *testing.T) {
	h := &restoreHooks{}
	s := &dpService{hooks: h, runCtx: bg, logger: slog.New(slog.DiscardHandler)}
	bind(t, s, "eth1")
	if len(h.calls) != 1 {
		t.Fatalf("calls = %q", h.calls)
	}
}

func TestRefreshInterval(t *testing.T) {
	for _, c := range []struct{ maxAge, want time.Duration }{
		{0, time.Hour},
		{week, time.Hour},
		{2 * time.Hour, 30 * time.Minute},
		{time.Minute, time.Minute},
	} {
		if got := RefreshInterval(c.maxAge); got != c.want {
			t.Errorf("RefreshInterval(%s) = %s, want %s", c.maxAge, got, c.want)
		}
	}
}

// TestLegacySecretCheckpointRestoresAsConfig0: a checkpoint written before config IDs
// holds one key; it is restored as config 0, active (what an old control plane's push
// means), and never written back in the old form.
func TestLegacySecretCheckpointRestoresAsConfig0(t *testing.T) {
	f := newCPFixture(t)
	legacy := `{"version":1,"dp_type":"test","saved_at":"2026-01-02T03:04:05Z","secret":"czNjcmV0","run":"running"}`
	if err := os.WriteFile(f.path, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	ac := f.read(t)
	if ac.Secret != nil || len(ac.Secrets) != 1 || ac.Secrets[0].ConfigID != 0 || string(ac.Secrets[0].Key) != "s3cret" || ac.Secrets[0].AcceptOnly {
		t.Fatalf("legacy secret read as %+v / %+v", ac.Secret, ac.Secrets)
	}
	h := &restoreHooks{}
	cp, _ := f.process(h)
	if !f.restore(cp, h) {
		t.Fatal("legacy checkpoint not restored")
	}
	if want := []string{"SyncSecret 0 s3cret false", "Start"}; !reflect.DeepEqual(h.calls, want) {
		t.Fatalf("replay = %q, want %q", h.calls, want)
	}
}

// TestSecretsReplayActiveLast: one entry per config ID, and an active push leaves the
// others accept-only, so the replay ends on the config that was active.
func TestSecretsReplayActiveLast(t *testing.T) {
	f := newCPFixture(t)
	_, s := f.process(&restoreHooks{})
	for _, r := range []*pb.DataplaneServiceSyncSecretRequest{
		{SharedSecret: []byte("k1"), ConfigId: 1},
		{SharedSecret: []byte("k1"), ConfigId: 1, AcceptOnly: true},
		{SharedSecret: []byte("k2"), ConfigId: 2},
		{SharedSecret: []byte("k5"), ConfigId: 5, AcceptOnly: true}, // a later accept-only push
	} {
		if _, err := s.SyncSecret(bg, r); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.SyncSecret(bg, &pb.DataplaneServiceSyncSecretRequest{SharedSecret: []byte("k"), ConfigId: 7}); err == nil {
		t.Fatal("config_id 7 accepted")
	}
	if _, err := s.StartDataplane(bg, nil); err != nil {
		t.Fatal(err)
	}
	h2 := &restoreHooks{}
	cp2, _ := f.process(h2)
	if !f.restore(cp2, h2) {
		t.Fatal("not restored")
	}
	want := []string{"SyncSecret 1 k1 true", "SyncSecret 5 k5 true", "SyncSecret 2 k2 false", "Start"}
	if !reflect.DeepEqual(h2.calls, want) {
		t.Fatalf("replay = %q, want %q", h2.calls, want)
	}
}

// TestDeletedSecretsLeaveTheCheckpoint: an active push that names the control plane's
// config IDs drops the keys of the others from the disk at once, on the same connection,
// and they do not come back when it settles. A refused one, or one that names none (an
// older control plane), drops nothing.
func TestDeletedSecretsLeaveTheCheckpoint(t *testing.T) {
	f := newCPFixture(t)
	h := &restoreHooks{}
	cp, s := f.process(h)
	gen := cp.markConnected()
	push := func(want string, r *pb.DataplaneServiceSyncSecretRequest) {
		t.Helper()
		if _, err := s.SyncSecret(bg, r); (err != nil) != (h.fail != "") {
			t.Fatal(err)
		}
		var got []string
		for _, e := range f.read(t).Secrets {
			got = append(got, fmt.Sprint(e.ConfigID, " ", string(e.Key), " ", e.AcceptOnly))
		}
		if strings.Join(got, ", ") != want {
			t.Fatalf("on disk: %s; want %s", strings.Join(got, ", "), want)
		}
	}
	push("0 k0 false", &pb.DataplaneServiceSyncSecretRequest{SharedSecret: []byte("k0"), ConfigId: 0, ConfigIds: []uint32{0}})
	push("0 k0 true, 1 k1 false", &pb.DataplaneServiceSyncSecretRequest{SharedSecret: []byte("k1"), ConfigId: 1, ConfigIds: []uint32{0, 1}})
	push("0 k0 true, 1 k1 true, 2 k2 false", &pb.DataplaneServiceSyncSecretRequest{SharedSecret: []byte("k2"), ConfigId: 2, ConfigIds: []uint32{0, 1, 2}})
	push("0 k0 true, 1 k1 true, 2 k2 false", &pb.DataplaneServiceSyncSecretRequest{SharedSecret: []byte("k2"), ConfigId: 2})
	h.fail = "SyncSecret"
	push("0 k0 true, 1 k1 true, 2 k2 false", &pb.DataplaneServiceSyncSecretRequest{SharedSecret: []byte("k2"), ConfigId: 2, ConfigIds: []uint32{1, 2}})
	h.fail = ""
	push("1 k1 true, 2 k2 false", &pb.DataplaneServiceSyncSecretRequest{SharedSecret: []byte("k2"), ConfigId: 2, ConfigIds: []uint32{1, 2}})

	// On a connection without a refused push, settle takes what that connection sent.
	cp.markDisconnected(gen)
	gen = cp.markConnected()
	push("2 k2 false, 1 k1 true", &pb.DataplaneServiceSyncSecretRequest{SharedSecret: []byte("k1"), ConfigId: 1, AcceptOnly: true})
	push("1 k1 true, 2 k2 false", &pb.DataplaneServiceSyncSecretRequest{SharedSecret: []byte("k2"), ConfigId: 2, ConfigIds: []uint32{1, 2}})
	push("2 k2 false", &pb.DataplaneServiceSyncSecretRequest{SharedSecret: []byte("k2"), ConfigId: 2, ConfigIds: []uint32{2}})
	cp.settle(gen)
	if got := f.read(t).Secrets; len(got) != 1 || got[0].ConfigID != 2 {
		t.Fatalf("after settle: %+v", got)
	}

	// The active secret is deleted and its config ID goes to another key before the
	// node hears of either: the node issues with the old key until the new active one.
	push("2 k2 false, 2 k9 true", &pb.DataplaneServiceSyncSecretRequest{SharedSecret: []byte("k9"), ConfigId: 2, AcceptOnly: true})
	push("2 k9 true, 3 k3 false", &pb.DataplaneServiceSyncSecretRequest{SharedSecret: []byte("k3"), ConfigId: 3, ConfigIds: []uint32{2, 3}})
}

// TestAcceptOnlyPushKeepsTheActiveConfig: the control plane demotes the active
// config (accept-only) before it pushes the new one; if that push fails, the node
// still issues with the old config, and the checkpoint must replay it as active.
func TestAcceptOnlyPushKeepsTheActiveConfig(t *testing.T) {
	f := newCPFixture(t)
	h := &restoreHooks{}
	_, s := f.process(h)
	if _, err := s.SyncSecret(bg, &pb.DataplaneServiceSyncSecretRequest{SharedSecret: []byte("ka"), ConfigId: 0}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SyncSecret(bg, &pb.DataplaneServiceSyncSecretRequest{SharedSecret: []byte("ka"), ConfigId: 0, AcceptOnly: true}); err != nil {
		t.Fatal(err)
	}
	h.fail = "SyncSecret"
	if _, err := s.SyncSecret(bg, &pb.DataplaneServiceSyncSecretRequest{SharedSecret: []byte("kb"), ConfigId: 1}); err == nil {
		t.Fatal("the failing push succeeded")
	}
	got := f.read(t).Secrets
	if want := []AppliedSecret{{ConfigID: 0, Key: []byte("ka")}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("secrets = %+v, want %+v", got, want)
	}
}

// A push without a session removes the BGP speaker from the checkpoint (no
// speaker is the default), and a malformed push is refused before the hook.
func TestBgpSpeakerCheckpoint(t *testing.T) {
	f := newCPFixture(t)
	h := &restoreHooks{}
	cp, s := f.process(h)
	cp.markConnected()
	pushAll(t, s)
	if got := f.read(t).BgpSpeaker; got == nil || got.Speaker == nil || got.Speaker.MED != 10 || len(got.VIPs) != 2 {
		t.Fatalf("checkpoint bgp speaker = %+v", got)
	}
	for _, bad := range []*pb.DataplaneServiceSetBgpSpeakerRequest{
		{Speaker: &pb.BgpSpeaker{Peer: "router.example", LocalAs: 64497, PeerAs: 64496}},
		{Speaker: &pb.BgpSpeaker{Peer: "2001:db8::1", LocalAs: 64497, PeerAs: 64496}},
		{Speaker: &pb.BgpSpeaker{Peer: "198.51.100.1", LocalAs: 70000, PeerAs: 64496}},
		{Speaker: &pb.BgpSpeaker{Peer: "198.51.100.1", LocalAs: 64497, PeerAs: 64496, HoldTime: 2}},
		{Speaker: &pb.BgpSpeaker{Peer: "198.51.100.1", LocalAs: 64497, PeerAs: 64496, BfdInterval: 20}},
		{Speaker: &pb.BgpSpeaker{Peer: "198.51.100.1", LocalAs: 64497, PeerAs: 64496, BfdInterval: 300, BfdDetectMult: 256}},
		{Speaker: &pb.BgpSpeaker{Peer: "198.51.100.1", LocalAs: 64497, PeerAs: 64496, GtsmHops: 255}},
		{Speaker: &pb.BgpSpeaker{Peer: "198.51.100.1", LocalAs: 64497, PeerAs: 64496, TcpAuth: "md5"}},
		{Speaker: &pb.BgpSpeaker{Peer: "198.51.100.1", LocalAs: 64497, PeerAs: 64496, TcpAuth: "tcp-ao", TcpAuthKey: "k"}},
		{Speaker: &pb.BgpSpeaker{Peer: "198.51.100.1", LocalAs: 64497, PeerAs: 64496}, Vips: []string{"not-an-ip"}},
	} {
		n := len(h.calls)
		if _, err := s.SetBgpSpeaker(bg, bad); err == nil {
			t.Errorf("accepted %+v", bad)
		}
		if len(h.calls) != n {
			t.Errorf("refused push reached the hook: %q", h.calls[n:])
		}
	}
	if _, err := s.SetBgpSpeaker(bg, &pb.DataplaneServiceSetBgpSpeakerRequest{
		Speaker: &pb.BgpSpeaker{Peer: "198.51.100.1", LocalAs: 64497, PeerAs: 64496, BfdInterval: 300, BfdDetectMult: 5}}); err != nil {
		t.Fatal(err)
	}
	if got := f.read(t).BgpSpeaker; got == nil || got.Speaker == nil || got.Speaker.BFDInterval != 300 || got.Speaker.BFDDetectMult != 5 {
		t.Fatalf("checkpoint with BFD = %+v", got)
	}
	// A node that restores without the control plane needs the key too.
	if _, err := s.SetBgpSpeaker(bg, &pb.DataplaneServiceSetBgpSpeakerRequest{
		Speaker: &pb.BgpSpeaker{Peer: "198.51.100.1", LocalAs: 64497, PeerAs: 64496, GtsmHops: 1, TcpAuth: "md5", TcpAuthKey: "s3cret-Key"}}); err != nil {
		t.Fatal(err)
	}
	if got := f.read(t).BgpSpeaker; got == nil || got.Speaker == nil || got.Speaker.GTSMHops != 1 || got.Speaker.TCPMD5Key != "s3cret-Key" {
		t.Fatalf("checkpoint with a protected session = %+v", got)
	}
	if _, err := s.SetBgpSpeaker(bg, &pb.DataplaneServiceSetBgpSpeakerRequest{Vips: []string{"203.0.113.10"}}); err != nil {
		t.Fatal(err)
	}
	if got := f.read(t).BgpSpeaker; got != nil {
		t.Fatalf("checkpoint keeps a removed speaker: %+v", got)
	}
}

// TestStartFillsFromTheCheckpoint: a Start that the control plane pushes before the
// destinations, routes, blocks or filter takes those from the checkpoint, and only what this
// process was not given; the push that follows replaces it.
func TestStartFillsFromTheCheckpoint(t *testing.T) {
	filled := []string{wantReplay[5], wantReplay[7], wantReplay[8], wantReplay[9], "Start"}
	start := func(t *testing.T, s *dpService) {
		t.Helper()
		if _, err := s.StartDataplane(bg, nil); err != nil {
			t.Fatal(err)
		}
	}
	expect := func(t *testing.T, h *restoreHooks, want ...string) {
		t.Helper()
		if !reflect.DeepEqual(h.calls, want) {
			t.Fatalf("calls:\n got %q\nwant %q", h.calls, want)
		}
	}
	setup := func(t *testing.T) (*cpFixture, *restoreHooks, *checkpoint, *dpService) {
		f := newCPFixture(t)
		f.confirmedProcess(t)
		h := &restoreHooks{}
		cp, s := f.process(h)
		cp.markConnected()
		return f, h, cp, s
	}
	t.Run("nothing given", func(t *testing.T) {
		_, h, _, s := setup(t)
		start(t, s)
		expect(t, h, filled...)
	})
	t.Run("filter given", func(t *testing.T) {
		_, h, _, s := setup(t)
		if _, err := s.SetPortFilter(bg, &pb.DataplaneServiceSetPortFilterRequest{}); err != nil {
			t.Fatal(err)
		}
		start(t, s)
		expect(t, h, "SetPortFilter []", filled[0], filled[1], filled[2], "Start")
	})
	t.Run("a refused part does not stop the start", func(t *testing.T) {
		_, h, _, s := setup(t)
		h.fail = "SetPortRoutes"
		start(t, s)
		expect(t, h, filled[0], filled[2], filled[3], "Start")
	})
	t.Run("settled before the start", func(t *testing.T) {
		_, h, cp, s := setup(t)
		bind(t, s, "eth1")
		cp.settle(cp.conn)
		start(t, s)
		expect(t, h, "BindInterface eth1", filled[0], "Start")
	})
	t.Run("too old", func(t *testing.T) {
		f, h, cp, s := setup(t)
		cp.maxAge = time.Hour
		f.clock.t = f.clock.t.Add(2 * time.Hour)
		start(t, s)
		expect(t, h, "Start")
	})
	t.Run("too old, settled before the start", func(t *testing.T) {
		f, h, cp, s := setup(t)
		cp.maxAge = time.Hour
		f.clock.t = f.clock.t.Add(2 * time.Hour)
		bind(t, s, "eth1")
		cp.settle(cp.conn)
		start(t, s)
		expect(t, h, "BindInterface eth1", "Start")
	})
	// A push that a running balancer refuses may be in the Hooks' staged config all the
	// same, and is newer than the checkpoint.
	refuseFilter := func(t *testing.T, h *restoreHooks, s *dpService) {
		t.Helper()
		h.fail, h.failOnce = "SetPortFilter", true
		if _, err := s.SetPortFilter(bg, &pb.DataplaneServiceSetPortFilterRequest{}); err == nil {
			t.Fatal("the push was not refused")
		}
	}
	t.Run("already running", func(t *testing.T) {
		_, h, _, s := setup(t)
		start(t, s)
		refuseFilter(t, h, s)
		h.calls, h.fail = nil, "Start"
		if _, err := s.StartDataplane(bg, nil); err == nil {
			t.Fatal("the second start was not refused")
		}
		expect(t, h)
	})
	t.Run("stopped and started again", func(t *testing.T) {
		_, h, _, s := setup(t)
		start(t, s)
		refuseFilter(t, h, s)
		h.calls = nil
		if _, err := s.StopDataplane(bg, nil); err != nil {
			t.Fatal(err)
		}
		start(t, s)
		expect(t, h, "Stop", "Start")
	})
	t.Run("a failed start is filled again", func(t *testing.T) {
		_, h, _, s := setup(t)
		h.fail, h.failOnce = "Start", true
		if _, err := s.StartDataplane(bg, nil); err == nil {
			t.Fatal("the start did not fail")
		}
		h.calls = nil
		start(t, s)
		expect(t, h, filled...)
	})
	t.Run("restored", func(t *testing.T) {
		f := newCPFixture(t)
		f.confirmedProcess(t)
		h := &restoreHooks{}
		cp, s := f.process(h)
		if !f.restore(cp, h) {
			t.Fatal("not restored")
		}
		start(t, s)
		expect(t, h, append(append([]string{}, wantReplay...), "Start")...)
	})
}

package reconcile

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/on-keyday/kscale/access"
	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/rpc"
	"github.com/on-keyday/kscale/service/openport"
	"github.com/on-keyday/kscale/service/vip"
	"github.com/on-keyday/objtrsf/trsf/mock"
)

func pfString(req *pb.DataplaneServiceSetPortFilterRequest) string {
	var parts []string
	for _, v := range req.Vips {
		var ps []string
		for _, p := range v.Ports {
			ps = append(ps, fmt.Sprintf("%s:%d", p.Proto, p.Port))
		}
		parts = append(parts, v.Vip+"="+strings.Join(ps, ","))
	}
	return strings.Join(parts, " ")
}

// TestPortFilterRequest: only VIPs with port_filter on are listed; every ACL's
// TCP/UDP ports are allowed on them, a source-limited ("@<ip>") port only on
// the IPv4 VIP, ICMP never; a bad VIP or a bad ACL is reported and left out;
// one VIP spelled two ways is one entry.
func TestPortFilterRequest(t *testing.T) {
	vips := []*pbaccess.ResourceVipActionGetResponseDTO{
		{Vip: "192.0.2.10", PortFilter: true},
		{Vip: "::ffff:192.0.2.10", PortFilter: true},
		{Vip: "2001:db8::10", PortFilter: true},
		{Vip: "192.0.2.99"},
		{Vip: "not-an-ip", PortFilter: true},
	}
	acls := []*pbaccess.ResourceOpenPortActionGetResponseDTO{
		{AclName: "a", Ports: []string{"tcp:443", "udp:443", "icmp:echo", "tcp:8539@203.0.113.5"}},
		{AclName: "b", Ports: []string{"tcp:443", "udp:9000"}},
		{AclName: "closed", Ports: []string{}},
		{AclName: "bad", Ports: []string{"tcp:022"}},
	}
	req, problems := PortFilterRequest(vips, acls)
	want := "192.0.2.10=tcp:443,tcp:8539,udp:443,udp:9000 2001:db8::10=tcp:443,udp:443,udp:9000"
	if got := pfString(req); got != want {
		t.Fatalf("request\n got %s\nwant %s", got, want)
	}
	if len(problems) != 2 || !strings.Contains(strings.Join(problems, ";"), "not-an-ip") || !strings.Contains(strings.Join(problems, ";"), "acl bad") {
		t.Fatalf("problems = %v", problems)
	}
	// Filtered with no declaration at all: the VIP is listed with no port (the
	// l4lb then forwards only routed ports) — not left out (which is "off").
	req, _ = PortFilterRequest(vips[:1], nil)
	if len(req.Vips) != 1 || len(req.Vips[0].Ports) != 0 {
		t.Fatalf("no ACL: %s", pfString(req))
	}
	// Off everywhere: nothing listed.
	req, _ = PortFilterRequest(vips[3:4], acls[:1])
	if len(req.Vips) != 0 {
		t.Fatalf("off: %s", pfString(req))
	}
}

type pfL4lb struct {
	pb.UnimplementedDataplaneServiceServer
	mu     sync.Mutex
	pushes []string
	err    error
}

func (f *pfL4lb) SetPortFilter(_ context.Context, req *pb.DataplaneServiceSetPortFilterRequest) (*wkt.Empty, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pushes = append(f.pushes, pfString(req))
	if f.err != nil {
		return nil, f.err
	}
	return &wkt.Empty{}, nil
}

func (f *pfL4lb) last() (string, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.pushes) == 0 {
		return "<none>", 0
	}
	return f.pushes[len(f.pushes)-1], len(f.pushes)
}

// TestPortFilterReconcile drives the loop through the real vip and open_port
// stores: vip apply with port_filter pushes the filter in the same call (its
// ConfirmPush sees it), an open_port change re-pushes, a port removed from the
// ACL leaves the set, and port_filter off pushes an empty filter.
func TestPortFilterReconcile(t *testing.T) {
	ctx := t.Context()
	b := dpbroker.New()
	l4 := &pfL4lb{}
	serveL4lb(t, b, "s1.l4lb.dp.system.kscale.local", l4)
	status := NewStatus()
	vipStore := vip.NewStore()
	vips := &vip.Handlers{Store: vipStore, ConfirmPush: func(gen uint64) error { return status.ResourceErrorSince(PortFilterResource, gen) }}
	ports := openport.New()
	PortFilter(ctx, vipStore, ports, b, status, slog.New(slog.NewTextHandler(io.Discard, nil)), time.Hour)

	if _, err := ports.Apply(ctx, &pbaccess.ResourceOpenPortActionApplyArgsDTO{AclName: "e2e", Ports: []string{"tcp:80", "udp:443"}}); err != nil {
		t.Fatal(err)
	}
	if got, _ := l4.last(); got != "" {
		t.Fatalf("no VIP filtered yet, pushed %q", got)
	}
	if _, err := vips.Apply(ctx, &pbaccess.ResourceVipActionApplyArgsDTO{Vip: "192.0.2.10", PortFilter: true}); err != nil {
		t.Fatal(err)
	}
	if got, _ := l4.last(); got != "192.0.2.10=tcp:80,udp:443" {
		t.Fatalf("after vip apply: %q", got)
	}
	if _, err := ports.Apply(ctx, &pbaccess.ResourceOpenPortActionApplyArgsDTO{AclName: "e2e", Ports: []string{"tcp:80"}}); err != nil {
		t.Fatal(err)
	}
	if got, _ := l4.last(); got != "192.0.2.10=tcp:80" {
		t.Fatalf("after the ACL lost udp:443: %q", got)
	}
	// An unchanged set is not pushed again.
	_, n := l4.last()
	if _, err := ports.Apply(ctx, &pbaccess.ResourceOpenPortActionApplyArgsDTO{AclName: "e2e", Ports: []string{"tcp:80"}}); err != nil {
		t.Fatal(err)
	}
	if _, n2 := l4.last(); n2 != n {
		t.Fatalf("an unchanged set was pushed again (%d -> %d)", n, n2)
	}
	if got := vipStore.Desired(); len(got) != 1 || !got[0].PortFilter {
		t.Fatalf("vip desired = %v", got)
	}
	if _, err := vips.Apply(ctx, &pbaccess.ResourceVipActionApplyArgsDTO{Vip: "192.0.2.10"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := l4.last(); got != "" {
		t.Fatalf("after port_filter off: %q", got)
	}
	// The l4lb refusing the set reaches vip apply.
	l4.mu.Lock()
	l4.err = fmt.Errorf("the loaded balancer object has no port filter")
	l4.mu.Unlock()
	if _, err := vips.Apply(ctx, &pbaccess.ResourceVipActionApplyArgsDTO{Vip: "192.0.2.10", PortFilter: true}); err == nil {
		t.Fatal("vip apply succeeded although the l4lb refused the filter")
	}
}

// serveOldL4lb registers an l4lb peer whose agent predates SetPortFilter: its
// RPC server knows no such method (Unimplemented).
func serveOldL4lb(t *testing.T, b *dpbroker.Broker, cn string) {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	clientT, serverT := mock.SetupClientServerEx(t, slog.LevelWarn)
	mock.BackgroundIO(t, clientT, serverT)
	mgr := rpc.NewRPCManager() // no DataplaneService registered: every method is unknown
	go func() {
		for {
			conn, err := serverT.AcceptBidirectionalStream(t.Context())
			if err != nil {
				return
			}
			go func() {
				magic, err := rpc.DecodeMagic(t.Context(), conn)
				if err != nil || magic != rpc.StreamMagicRPCS {
					conn.CloseBoth()
					return
				}
				mgr.HandleService(t.Context(), logger, conn)
			}()
		}
	}()
	fc := &l4Conn{done: make(chan struct{})}
	t.Cleanup(func() { close(fc.done) })
	b.Add("l4lb", peer.NewPeer(muxClient{conn: fc, mux: clientT}, access.NewContextCollector().CollectUser(access.NewUserContext(access.NewRootAuthority(cn), nil))))
}

// TestPortFilterOldAgent: an agent without SetPortFilter is fine while nothing
// is filtered (it forwards every port, as asked) and an error once a VIP is.
func TestPortFilterOldAgent(t *testing.T) {
	ctx := t.Context()
	b := dpbroker.New()
	serveOldL4lb(t, b, "old.l4lb.dp.system.kscale.local")
	status := NewStatus()
	vipStore := vip.NewStore()
	vips := &vip.Handlers{Store: vipStore, ConfirmPush: func(gen uint64) error { return status.ResourceErrorSince(PortFilterResource, gen) }}
	PortFilter(ctx, vipStore, openport.New(), b, status, slog.New(slog.NewTextHandler(io.Discard, nil)), time.Hour)
	if _, err := vips.Apply(ctx, &pbaccess.ResourceVipActionApplyArgsDTO{Vip: "192.0.2.10"}); err != nil {
		t.Fatalf("nothing filtered, old agent: %v", err)
	}
	if err := status.ResourceError(PortFilterResource); err != nil {
		t.Fatalf("status: %v", err)
	}
	if _, err := vips.Apply(ctx, &pbaccess.ResourceVipActionApplyArgsDTO{Vip: "192.0.2.10", PortFilter: true}); err == nil {
		t.Fatal("a filter the old agent cannot enforce was confirmed")
	}
}

// silentL4lb never answers SetPortFilter.
type silentL4lb struct {
	pb.UnimplementedDataplaneServiceServer
	end chan struct{}
}

func (f *silentL4lb) SetPortFilter(context.Context, *pb.DataplaneServiceSetPortFilterRequest) (*wkt.Empty, error) {
	<-f.end
	return nil, fmt.Errorf("the test is over")
}

// TestPortFilterPushIsBounded: an l4lb that does not answer holds up an apply only for the
// time of one push, and the apply reports it.
func TestPortFilterPushIsBounded(t *testing.T) {
	ctx := t.Context()
	b := dpbroker.New()
	stuck := &silentL4lb{end: make(chan struct{})}
	status := NewStatus()
	vipStore := vip.NewStore()
	vips := &vip.Handlers{Store: vipStore, ConfirmPush: func(gen uint64) error { return status.ResourceErrorSince(PortFilterResource, gen) }}
	portFilterLoop(ctx, vipStore, openport.New(), b, status, slog.New(slog.DiscardHandler), time.Hour, 50*time.Millisecond)
	serveL4lb(t, b, "s1.l4lb.dp.system.kscale.local", stuck)
	t.Cleanup(func() { close(stuck.end) }) // before serveL4lb's own, which waits for the call
	done := make(chan error, 1)
	go func() {
		_, err := vips.Apply(ctx, &pbaccess.ResourceVipActionApplyArgsDTO{Vip: "192.0.2.10", PortFilter: true})
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("vip apply succeeded although the l4lb did not answer")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("vip apply still waits for an l4lb that does not answer")
	}
}

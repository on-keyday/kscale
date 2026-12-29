package reconcile

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/on-keyday/kscale/dpbroker"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/protobuf/wkt"
	"github.com/on-keyday/kscale/rpc"
	"github.com/on-keyday/kscale/service/vip"
)

// vipDns serves SetVips and keeps the sets it took, a repeated one once.
type vipDns struct {
	pb.UnimplementedDnsControlServiceServer
	mu   sync.Mutex
	err  error
	sets []string
}

func (f *vipDns) SetVips(_ context.Context, req *pb.DnsControlServiceSetVipsRequest) (*wkt.Empty, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	set := "[" + strings.Join(req.Vips, " ")
	if len(req.Withdrawn) > 0 {
		set += " -" + strings.Join(req.Withdrawn, " -")
	}
	if set += "]"; len(f.sets) == 0 || f.sets[len(f.sets)-1] != set {
		f.sets = append(f.sets, set)
	}
	return &wkt.Empty{}, nil
}

func (f *vipDns) setErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

func (f *vipDns) got() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.sets, " ")
}

func TestDnsVipsReconcile(t *testing.T) {
	ctx := t.Context()
	b := dpbroker.New()
	const cn, oldCN = "s1.dns.dp.system.kscale.local", "s2.dns.dp.system.kscale.local"
	node := &vipDns{}
	serve := func(cn string, impl pb.DnsControlServiceServer) {
		servePeer(t, b, "dns", cn, func(mgr *rpc.RPCManager) { pb.RegisterDnsControlServiceServer(mgr, impl) })
	}
	serve(cn, node)
	servePeer(t, b, "dns", oldCN, func(*rpc.RPCManager) {}) // predates SetVips: the method is not registered

	store, status := vip.NewStore(), NewStatus()
	h := &vip.Handlers{Store: store, ConfirmPush: func(gen uint64) error { return status.ResourceErrorSince(DnsVipsResource, gen) }}
	DnsVips(ctx, vip.Assigned{Store: store}, b, status, slog.New(slog.DiscardHandler), 20*time.Millisecond)
	apply := func(v string, echo bool) error {
		_, err := h.Apply(ctx, &pbaccess.ResourceVipActionApplyArgsDTO{Vip: v, IcmpEcho: echo})
		return err
	}
	wait := func(want string) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); node.got() != want; time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("pushed %s, want %s", node.got(), want)
			}
		}
	}

	wait("[]")
	if err := errors.Join(apply("192.0.2.1", false), apply("192.0.2.2", false), apply("192.0.2.2", true)); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Delete(ctx, &pbaccess.ResourceVipActionDeleteArgsDTO{Vip: "192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	const sofar = "[] [192.0.2.1] [192.0.2.1 -192.0.2.2] [192.0.2.2 -192.0.2.1]" // one is on standby
	wait(sofar)

	// A refused push is the apply's result, and is sent again.
	node.setErr(errors.New("the provider refused it"))
	if err := apply("192.0.2.3", false); err == nil || !strings.Contains(err.Error(), "the provider refused it") {
		t.Fatalf("apply = %v, want the node's error", err)
	}
	node.setErr(nil)
	wait(sofar + " [192.0.2.2 -192.0.2.1 -192.0.2.3]")
	for end := time.Now().Add(5 * time.Second); status.ResourceError(DnsVipsResource) != nil; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal(status.ResourceError(DnsVipsResource))
		}
	}

	// The set is the same, but the node fails to publish it now (it was started
	// again, or got another token): its status says so, until it does not.
	waitStatus := func(failed bool) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); (status.ResourceError(DnsVipsResource) != nil) != failed; time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("status = %v, want failed %v", status.ResourceError(DnsVipsResource), failed)
			}
		}
	}
	node.setErr(errors.New("the token was revoked"))
	waitStatus(true)
	node.setErr(nil)
	waitStatus(false)

	for _, v := range []string{"192.0.2.2", "192.0.2.3"} {
		if _, err := h.Delete(ctx, &pbaccess.ResourceVipActionDeleteArgsDTO{Vip: v}); err != nil {
			t.Fatal(err)
		}
	}
	// Applied again: no longer a deleted one.
	if err := apply("192.0.2.1", false); err != nil {
		t.Fatal(err)
	}
	wait(sofar + " [192.0.2.2 -192.0.2.1 -192.0.2.3] [192.0.2.3 -192.0.2.1 -192.0.2.2] [ -192.0.2.1 -192.0.2.2 -192.0.2.3]" +
		" [192.0.2.1 -192.0.2.2 -192.0.2.3]")
}

// Only a VIP that is deleted, or on standby, is withdrawn. Each case is a control plane's store as it is
// when a dns node connects, and what the node is sent.
func TestDnsVipsWithdrawsOnlyWhatWasDeleted(t *testing.T) {
	ctx := t.Context()
	restored := func(raw string) *vip.Store {
		s := vip.NewStore()
		if err := s.Restore([]byte(raw)); err != nil {
			t.Fatal(err)
		}
		return s
	}
	del := func(s *vip.Store, vips ...string) *vip.Store {
		for _, v := range vips {
			if _, err := (&vip.Handlers{Store: s}).Delete(ctx, &pbaccess.ResourceVipActionDeleteArgsDTO{Vip: v}); err != nil {
				t.Fatal(err)
			}
		}
		return s
	}
	// A control plane that lost its state, saved (another resource was applied to it)
	// and restarted.
	lost, err := vip.NewStore().Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		store *vip.Store
		want  string
	}{
		{"never had a state", vip.NewStore(), "[]"},
		{"lost, saved and restarted", restored(string(lost)), "[]"},
		{"lost, then a VIP it never had is deleted", del(restored(string(lost)), "192.0.2.1"), "[]"},
		{"the last VIP deleted", del(restored(`{"192.0.2.1":false}`), "192.0.2.1"), "[ -192.0.2.1]"},
		{"a VIP deleted, one left", del(restored(`{"192.0.2.1":false,"192.0.2.2":false}`), "192.0.2.1"), "[192.0.2.2 -192.0.2.1]"},
		{"one on standby", restored(`{"192.0.2.1":false,"192.0.2.2":false}`), "[192.0.2.2 -192.0.2.1]"},
		{"the one in use deleted", del(restored(`{"192.0.2.1":false,"192.0.2.2":false}`), "192.0.2.2"), "[192.0.2.1 -192.0.2.2]"},
		{"one of each family", restored(`{"192.0.2.1":false,"2001:db8::1":false}`), "[192.0.2.1 2001:db8::1]"},
		{"only one that is not an address", restored(`{"192.0.2.1/32":false}`), "[]"},
		{"one that is not an address among others", restored(`{"192.0.2.1/32":false,"192.0.2.2":false}`), "[192.0.2.2]"},
		{"that one deleted", del(restored(`{"192.0.2.1/32":false,"192.0.2.2":false}`), "192.0.2.1/32"), "[192.0.2.2]"},
		{"only IPv6", restored(`{"2001:db8::1":false}`), "[2001:db8::1]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, status, node := dpbroker.New(), NewStatus(), &vipDns{}
			DnsVips(t.Context(), vip.Assigned{Store: tc.store}, b, status, slog.New(slog.DiscardHandler), 10*time.Millisecond)
			const cn = "s1.dns.dp.system.kscale.local"
			servePeer(t, b, "dns", cn, func(mgr *rpc.RPCManager) { pb.RegisterDnsControlServiceServer(mgr, node) })
			for end := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
				if _, ok := status.Get(DnsVipsResource, cn); ok {
					break
				}
				if time.Now().After(end) {
					t.Fatal("nothing was pushed")
				}
			}
			time.Sleep(50 * time.Millisecond) // ticks
			if got := node.got(); got != tc.want {
				t.Errorf("pushed %s, want %s", got, tc.want)
			}
			if err := status.ResourceError(DnsVipsResource); err != nil {
				t.Error(err)
			}
		})
	}
}

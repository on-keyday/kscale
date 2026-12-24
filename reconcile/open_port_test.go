package reconcile

import (
	"context"
	"errors"
	"log/slog"
	"reflect"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/on-keyday/kscale/dpbroker"
	"github.com/on-keyday/kscale/peer"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/service/openport"
)

const opRouter = "r1.router.dp.system.kscale.local"

// opFixture is the open_port loop with one router, in a synctest bubble.
type opFixture struct {
	store  *openport.Handlers
	b      *dpbroker.Broker
	status *Status

	mu       sync.Mutex
	pushes   []string // "<acl> <ports>" of each push
	err      error    // what the router answers
	hang     bool     // it answers only when the push is given up
	unplaced []string
}

func newOPFixture(t *testing.T, grace time.Duration) *opFixture {
	f := &opFixture{store: openport.New(), b: dpbroker.New(), status: NewStatus()}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	push := func(ctx context.Context, _ *peer.Peer, req *pb.RouterServiceDesireOpenPortRequest) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		var ports []string
		for _, p := range req.Ports {
			ports = append(ports, p.Protocol)
		}
		f.pushes = append(f.pushes, req.AclName+" "+strings.Join(ports, ","))
		if f.hang {
			f.mu.Unlock()
			<-ctx.Done()
			f.mu.Lock()
			return ctx.Err()
		}
		return f.err
	}
	openPortLoop(ctx, f.store, func() []string {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.unplaced
	}, f.b, f.status, grace, push, slog.New(slog.DiscardHandler))
	return f
}

func (f *opFixture) set(fn func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn()
}

func (f *opFixture) apply(t *testing.T, acl string, ports ...string) {
	t.Helper()
	if _, err := f.store.Apply(context.Background(), &pbaccess.ResourceOpenPortActionApplyArgsDTO{AclName: acl, Ports: ports}); err != nil {
		t.Fatal(err)
	}
}

// want checks the pushes since the last want.
func (f *opFixture) want(t *testing.T, what string, pushes ...string) {
	t.Helper()
	synctest.Wait()
	f.mu.Lock()
	defer f.mu.Unlock()
	if !reflect.DeepEqual(f.pushes, pushes) {
		t.Errorf("%s: pushes = %q, want %q", what, f.pushes, pushes)
	}
	f.pushes = nil
}

// A push that fails is tried again, less and less often, until one goes through; its
// error stays in the status until then. A change is pushed at once in between.
func TestOpenPortRetries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newOPFixture(t, 0)
		f.b.Add("router", l4Peer(t, opRouter))
		f.apply(t, "edge", "tcp:80")
		f.want(t, "applied", "edge tcp")
		time.Sleep(time.Hour)
		f.want(t, "nothing changed")

		f.set(func() { f.err = errors.New("no answer") })
		f.apply(t, "edge") // closes the port
		f.want(t, "failed", "edge ")
		if err := f.status.ResourceError("open_port"); err == nil {
			t.Error("the failure is not in the status")
		}
		time.Sleep(openPortRetryMin + openPortTick)
		f.want(t, "first retry", "edge ")
		time.Sleep(openPortRetryMin)
		f.want(t, "too early for the second")
		time.Sleep(openPortRetryMin + openPortTick)
		f.want(t, "second retry", "edge ")
		f.apply(t, "edge", "udp:53")
		f.want(t, "a change", "edge udp")
		f.set(func() { f.err = nil })
		time.Sleep(openPortRetryMax + openPortTick)
		f.want(t, "went through", "edge udp")
		if err := f.status.ResourceError("open_port"); err != nil {
			t.Errorf("status after the retry: %v", err)
		}
		time.Sleep(time.Hour)
		f.want(t, "after it")
	})
}

func TestOpenPortBackoff(t *testing.T) {
	for n, want := range map[int]time.Duration{1: openPortRetryMin, 2: 2 * openPortRetryMin, 3: 4 * openPortRetryMin, 6: openPortRetryMax, 1000: openPortRetryMax} {
		if got := openPortBackoff(n); got != want {
			t.Errorf("after %d failures: %v, want %v", n, got, want)
		}
	}
}

// A router that does not answer is given up on after one ACL, and a declaration that
// does not parse is not tried again.
func TestOpenPortNoAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newOPFixture(t, 0)
		f.b.Add("router", l4Peer(t, opRouter))
		f.apply(t, "a", "tcp:80")
		f.want(t, "a", "a tcp")
		f.set(func() { f.hang = true })
		start := time.Now()
		f.apply(t, "b", "tcp:80")
		if d := time.Since(start); d != openPortPushTimeout {
			t.Errorf("the apply waited %v", d)
		}
		f.set(func() { f.hang = false })
		synctest.Wait()
		f.set(func() {
			if len(f.pushes) != 1 {
				t.Errorf("pushes = %q, want one", f.pushes)
			}
		})
		time.Sleep(openPortRetryMin + openPortTick)
		f.set(func() { f.pushes = nil })
		time.Sleep(time.Hour)
		f.want(t, "after the retry")

		f.apply(t, "c", "nonsense")
		f.set(func() { f.pushes = nil })
		time.Sleep(time.Hour)
		f.want(t, "a bad port")
		if err := f.status.ResourceError("open_port"); err == nil {
			t.Error("the bad port is not in the status")
		}
	})
}

// For the startup grace, an ACL whose container has no known node is left on the router
// as it is while the others are pushed; it is pushed when the node is known, or at the
// end of the grace. After that nothing is left alone.
func TestOpenPortStartupHold(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, known := range []bool{true, false} {
			f := newOPFixture(t, time.Minute)
			f.set(func() { f.unplaced = []string{"svc"} })
			f.apply(t, "edge", "tcp:80")
			f.apply(t, "svc")
			f.b.Add("router", l4Peer(t, opRouter))
			f.want(t, "at the start", "edge tcp")
			if w := f.status.Withheld("open_port", "svc"); len(w) != 1 || len(f.status.Withheld("open_port", "edge")) != 0 {
				t.Errorf("withheld: svc %q", w)
			}
			time.Sleep(30 * time.Second)
			f.want(t, "still not known")
			if known {
				f.set(func() { f.unplaced = nil })
				time.Sleep(openPortTick)
			} else {
				time.Sleep(30*time.Second + openPortTick)
			}
			synctest.Wait()
			f.mu.Lock()
			if len(f.pushes) != 2 {
				t.Errorf("known=%v: pushes = %q, want both ACLs", known, f.pushes)
			}
			f.pushes = nil
			f.mu.Unlock()
			if e, ok := f.status.Get("open_port", opRouter); !ok || !e.OK || len(f.status.Withheld("open_port", "svc")) != 0 {
				t.Errorf("known=%v: status = %+v", known, e)
			}
			time.Sleep(time.Hour)
			f.want(t, "after the hold")
		}
	})
}

// A router agent from before the brake (router/dev.SyncACL) repeats a change that was cut
// off, and with it the router's reload: such a push waits for the next change.
func TestOpenPortOldAgentCutOff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newOPFixture(t, 0)
		f.b.Add("router", l4Peer(t, opRouter))
		for _, msg := range []string{
			"failed to apply config (router will reload in 5 min): EOF",
			"lost connection after config (router will reload in 5 min): EOF",
			"failed to set safety reload timer: EOF",
			"failed to cancel reload or save: EOF",
		} {
			f.set(func() { f.err = errors.New(msg) })
			f.apply(t, "edge", "tcp:80")
			f.want(t, msg, "edge tcp")
			time.Sleep(time.Hour)
			f.want(t, msg+": later")
			if err := f.status.ResourceError("open_port"); err == nil {
				t.Error("the failure is not in the status")
			}
		}
		f.set(func() { f.err = nil })
		f.apply(t, "edge", "udp:53")
		f.want(t, "the next change", "edge udp")
	})
}

// Such an agent may also be too late to say it: a push that ran into its timeout twice
// waits for the next change, also when the tries in between failed for another reason.
func TestOpenPortStopsAfterTimeouts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newOPFixture(t, 0)
		f.b.Add("router", l4Peer(t, opRouter))
		f.set(func() { f.hang = true })
		f.apply(t, "edge", "tcp:80")
		f.want(t, "too late", "edge tcp")
		f.set(func() { f.hang, f.err = false, errors.New("failed to connect") })
		time.Sleep(openPortRetryMin + openPortTick)
		f.want(t, "a retry", "edge tcp")
		f.set(func() { f.hang = true })
		time.Sleep(time.Hour)
		f.want(t, "too late again, then none", "edge tcp")
		f.set(func() { f.hang, f.err = false, errors.New("failed to connect") })
		f.apply(t, "edge", "udp:53")
		f.want(t, "the next change", "edge udp")
		time.Sleep(openPortBackoff(4) + openPortTick) // the fourth failure in a row
		f.want(t, "which is retried as any", "edge udp")
	})
}

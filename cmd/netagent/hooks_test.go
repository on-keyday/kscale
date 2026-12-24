package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"reflect"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/on-keyday/kscale/netmgr"
	"github.com/on-keyday/kscale/stat"
)

// fakeManager records the calls that reach the kernel in netmgr.VIPManager.
type fakeManager struct {
	bindErr, remoteErr error
	mu                 sync.Mutex // of calls, where the agent's own goroutine makes one
	calls              []string
	remotes            []netmgr.RemoteInfo // of the last UpdateRemote
}

func (f *fakeManager) BindToDevice(dev string, _ *slog.Logger) error {
	f.calls = append(f.calls, "bind "+dev)
	return f.bindErr
}
func (f *fakeManager) UpdateRemote(r []netmgr.RemoteInfo, _ *slog.Logger) error {
	f.calls, f.remotes = append(f.calls, "remotes"), r
	return f.remoteErr
}
func (*fakeManager) UpdateVIP(netip.Prefix, *slog.Logger) error { return nil }
func (*fakeManager) RemoveVIP(netip.Addr, *slog.Logger) error   { return nil }
func (*fakeManager) AppliedVIPs() []netip.Addr                  { return nil }
func (f *fakeManager) Converge(*slog.Logger) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "converge")
}

func testHooks() (*netHooks, *fakeManager) {
	f := &fakeManager{}
	return newNetHooks(f, slog.New(slog.DiscardHandler)), f
}

func (f *fakeManager) want(t *testing.T, calls ...string) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if !reflect.DeepEqual(f.calls, calls) {
		t.Fatalf("calls %q, want %q", f.calls, calls)
	}
}

func bound(h *netHooks) []string {
	if b := h.Stats()[0].CdnAppRealtime.BoundIfaces; b != nil {
		return b.Items
	}
	return nil
}

var testFronts = []stat.DestEntry{{ServerID: 1, HardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, 1}, IPAddr: netip.MustParseAddr("198.51.100.1")}}

// Fronts that arrive before the interface are applied once at the bind; so is an empty
// list, which removes the tunnels of a previous run. No list says nothing about them.
func TestFrontsBeforeTheBind(t *testing.T) {
	for _, c := range []struct {
		name   string
		push   bool
		fronts []stat.DestEntry
		calls  []string
	}{
		{"none pushed", false, nil, []string{"bind eth0"}},
		{"an empty list", true, nil, []string{"bind eth0", "remotes"}},
		{"one front", true, testFronts, []string{"bind eth0", "remotes"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			h, f := testHooks()
			if c.push {
				if err := h.UpdateRemote(c.fronts); err != nil {
					t.Fatal(err)
				}
				f.want(t)
			}
			if err := h.BindInterface("eth0"); err != nil {
				t.Fatal(err)
			}
			f.want(t, c.calls...)
			if len(f.remotes) != len(c.fronts) {
				t.Fatalf("applied %v, want %v", f.remotes, c.fronts)
			}
		})
	}
}

// The running agent has the manager converge every convergeInterval, until it stops.
func TestAgentKeepsConverging(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		f := &fakeManager{}
		startNetHooks(ctx, f, slog.New(slog.DiscardHandler))
		time.Sleep(convergeInterval - 1)
		synctest.Wait()
		f.want(t)
		time.Sleep(convergeInterval + 1)
		synctest.Wait()
		f.want(t, "converge", "converge")
		stop()
		time.Sleep(2 * convergeInterval)
		synctest.Wait()
		f.want(t, "converge", "converge")
	})
}

// Tunnels that fail are the manager's to try again: the bind and the push stand, and the
// agent reports the interface the manager is bound to.
func TestTunnelFailureFailsNoPush(t *testing.T) {
	h, f := testHooks()
	f.remoteErr = errors.New("file exists")
	if err := h.UpdateRemote(testFronts); err != nil {
		t.Fatal(err)
	}
	for _, dev := range []string{"eth0", "eth1"} {
		if err := h.BindInterface(dev); err != nil {
			t.Fatal(err)
		}
		if got := bound(h); !reflect.DeepEqual(got, []string{dev}) {
			t.Fatalf("reports %v, bound to %s", got, dev)
		}
	}
	if err := h.UpdateRemote(testFronts); err != nil {
		t.Fatal(err)
	}
	f.want(t, "bind eth0", "remotes", "bind eth1", "remotes", "remotes")

	f.bindErr = errors.New("no such device")
	if err := h.BindInterface("eth2"); err == nil {
		t.Fatal("bound to a device that is not there")
	}
	if got := bound(h); !reflect.DeepEqual(got, []string{"eth1"}) {
		t.Fatalf("reports %v after a bind that failed, want eth1", got)
	}
}

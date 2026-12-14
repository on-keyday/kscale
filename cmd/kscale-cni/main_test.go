package main

import (
	"bytes"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/on-keyday/kscale/workload/podnet"
)

// An ADD between its Allocate and its veth holds the node lock, so the next
// ADD's reclaim (which run does under the same lock) waits for it and then
// finds its veth: the in-flight lease is kept. A lease left by a sandbox gone
// without a DEL is freed, and the next pod gets that IP on a full subnet.
func TestReclaimSparesInFlightAdd(t *testing.T) {
	dataDir := t.TempDir()
	ipam, err := podnet.NewIPAM(filepath.Join(dataDir, "kscale"), netip.MustParsePrefix("198.51.100.0/30")) // only .2
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	veths := map[string]bool{} // the host veths on the "node"
	wired := func(id string) bool { mu.Lock(); defer mu.Unlock(); return veths[id] }

	// A sandbox that went without a DEL: its lease uses up the subnet.
	if _, err := ipam.Allocate("gone"); err != nil {
		t.Fatal(err)
	}

	// ADD of "inflight": takes the node lock, and its Allocate finds the subnet
	// full until something reclaims. Here the reclaim of an earlier ADD would
	// have run; do it under the lock as run does, then allocate.
	held, err := lockNode(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	var released atomic.Bool
	unlock := func() { once.Do(func() { released.Store(true); held() }) }
	t.Cleanup(unlock) // a failing test must not leave the goroutine blocked
	var log bytes.Buffer
	reclaimLeases(&log, ipam, wired)
	if !strings.Contains(log.String(), "reclaimed [198.51.100.2]") {
		t.Fatalf("lease of the veth-less sandbox not reclaimed: %q", log.String())
	}
	ip, err := ipam.Allocate("inflight")
	if err != nil || ip != netip.MustParseAddr("198.51.100.2") {
		t.Fatalf("Allocate after reclaim = %v, %v", ip, err)
	}

	// The next ADD arrives while "inflight" has its lease but no veth yet.
	done := make(chan string)
	go func() {
		unlock, err := lockNode(dataDir)
		if err != nil {
			done <- err.Error()
			return
		}
		defer unlock()
		if !released.Load() {
			done <- "got the node lock while the in-flight ADD held it"
			return
		}
		var log bytes.Buffer
		reclaimLeases(&log, ipam, wired)
		done <- log.String()
	}()
	// Give the goroutine time to try the lock; whether it got in early is
	// decided by released, not by this delay.
	select {
	case out := <-done:
		t.Fatalf("reclaim ran while an ADD held the node lock: %q", out)
	case <-time.After(300 * time.Millisecond):
	}
	mu.Lock()
	veths["inflight"] = true // its Setup made the veth
	mu.Unlock()
	unlock()
	if out := <-done; out != "" {
		t.Fatalf("reclaim after the in-flight ADD: %q, want nothing freed", out)
	}
	if got, ok, err := ipam.Lookup("inflight"); err != nil || !ok || got != ip {
		t.Fatalf("in-flight ADD's lease = %v %v %v, want %v kept", got, ok, err, ip)
	}
}

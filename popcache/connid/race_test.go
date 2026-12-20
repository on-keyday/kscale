package lbconnid

import (
	"bytes"
	"sync"
	"testing"
)

// TestConcurrentAccess hammers the generator the way the popcache server uses
// it: quic-go goroutines issuing connection IDs while the control plane pushes
// QUIC-LB configs (SyncSecret -> SetConfig) and the ops plane changes the
// server ID. Run under -race this is what pins down the lock handling; the
// generator used to read g.serverID after dropping the RLock (and read
// g.sharedKey/g.rotation with no lock at all), which -race catches here.
func TestConcurrentAccess(t *testing.T) {
	g := NewQUICLBConnIDGenerator(1, 17)
	const gens = 6
	const iterations = 300

	// Keys are distinct per config ID so every SetConfig(id) with a new id
	// really switches the active config, and a repeated SetConfig(id) pushes
	// the identical (id, key) the way a control-plane reconnect does.
	key := func(id uint8) []byte {
		return bytes.Repeat([]byte{0x40 ^ id, 0x97 ^ id, id, 0xa5}, KeyLen/4)
	}

	var wg sync.WaitGroup
	t0 := make(chan struct{})

	issue := func() {
		defer wg.Done()
		<-t0
		for n := 0; n < iterations; n++ {
			cid, err := g.GenerateConnectionID()
			if err != nil {
				t.Errorf("GenerateConnectionID: %v", err)
				return
			}
			if cid.Len() != g.ConnectionIDLen() {
				t.Errorf("CID length %d, want %d", cid.Len(), g.ConnectionIDLen())
				return
			}
			// A CID is issued from one consistent snapshot: its codepoint is
			// either the reserved 0b111 (no config yet) or one of the four
			// config IDs this test assigns — never a torn or other value.
			if got := cid.Bytes()[0] >> 5; got != UnconfiguredConfigID && got > 3 {
				t.Errorf("config rotation 0b%03b not in {0b111, 0..3}", got)
				return
			}
			_, _ = g.ServerID(), g.ConfigID()
		}
	}
	for i := 0; i < gens; i++ {
		wg.Add(1)
		go issue()
	}

	wg.Add(1)
	go func() { // ops plane
		defer wg.Done()
		<-t0
		for n := 0; n < iterations; n++ {
			g.SetServerID(uint32(n))
		}
	}()

	wg.Add(1)
	go func() { // control plane: rotate configs, re-push the current one twice
		defer wg.Done()
		<-t0
		for n := 0; n < iterations; n++ {
			id := uint8(n % 4)
			k := key(id)
			for i := 0; i < 3; i++ {
				if _, err := g.SetConfig(id, k); err != nil {
					t.Errorf("SetConfig(%d): %v", id, err)
					return
				}
			}
		}
	}()

	close(t0)
	wg.Wait()
}

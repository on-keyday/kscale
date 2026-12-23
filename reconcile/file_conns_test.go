package reconcile

import (
	"testing"

	"github.com/on-keyday/kscale/peer"
)

// A node that connects just before the connections are listed is in the list, so what its
// push learned is kept; one that is gone is forgotten.
func TestFileConnsRetainListsUnderTheLock(t *testing.T) {
	conns := &fileConns{m: map[*peer.Peer]*fileConn{}}
	gone, connected := new(peer.Peer), new(peer.Peer)
	conns.of(gone)
	kept := conns.of(connected)
	conns.retain(func() []*peer.Peer {
		if conns.mu.TryLock() {
			conns.mu.Unlock()
			t.Error("listed without the lock: a node pushed to after this would be forgotten")
		}
		return []*peer.Peer{connected}
	})
	if len(conns.m) != 1 || conns.of(connected) != kept {
		t.Fatalf("kept %d connections, want the connected one alone", len(conns.m))
	}
}

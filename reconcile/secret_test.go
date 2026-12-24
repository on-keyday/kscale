package reconcile

import (
	"context"
	"maps"
	"slices"
	"testing"

	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/service/secret"
)

// TestSecretRequestsAcceptOnlyFirst: the requests carry each secret's config ID, the
// accept-only ones first and the active (last created) one last, whatever order the
// store lists them in.
func TestSecretRequestsAcceptOnlyFirst(t *testing.T) {
	store := secret.NewStore()
	h := &secret.Handlers{Store: store}
	for _, n := range []string{"b", "c", "a"} { // a, the last created, is the active one
		if _, err := h.Apply(context.Background(), &pbaccess.ResourceSecretActionApplyArgsDTO{Name: n}); err != nil {
			t.Fatal(err)
		}
	}
	desired := store.Desired()
	var active secret.Config
	for _, c := range desired {
		if !c.AcceptOnly {
			active = c
		}
	}
	reqs := secretRequests(desired)
	if len(reqs) != 3 {
		t.Fatalf("%d requests, want 3", len(reqs))
	}
	seen := map[uint32]bool{}
	for i, r := range reqs {
		last := i == len(reqs)-1
		if r.AcceptOnly == last {
			t.Fatalf("request %d: accept_only=%v; want the active config only last", i, r.AcceptOnly)
		}
		if seen[r.ConfigId] {
			t.Fatalf("config ID %d sent twice", r.ConfigId)
		}
		seen[r.ConfigId] = true
		if len(r.SharedSecret) != 16 {
			t.Fatalf("request %d: %d-byte key", i, len(r.SharedSecret))
		}
		if i > 0 && !last && reqs[i-1].ConfigId > r.ConfigId {
			t.Fatal("accept-only configs not in config ID order")
		}
	}
	for i, r := range reqs {
		named := slices.Sorted(slices.Values(r.ConfigIds))
		if last := i == len(reqs)-1; (last && !slices.Equal(named, slices.Sorted(maps.Keys(seen)))) || (!last && named != nil) {
			t.Fatalf("request %d names the config IDs %v; want all of them in the last request only", i, named)
		}
	}
	if got := reqs[len(reqs)-1].ConfigId; got != uint32(active.ConfigID) {
		t.Fatalf("last request carries config %d, want the active %d", got, active.ConfigID)
	}
}

func TestSecretRequestsEmpty(t *testing.T) {
	if reqs := secretRequests(nil); len(reqs) != 0 {
		t.Fatalf("%d requests for no secret", len(reqs))
	}
}

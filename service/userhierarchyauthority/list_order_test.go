package userhierarchyauthority_test

import (
	"context"
	"slices"
	"testing"

	"github.com/on-keyday/kscale/access"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/service/userhierarchyauthority"
)

const listDomain = "kscale.local"

// authorityHandlers is the resource over a CA tree holding the given authorities
// (bare names, without the CA domain), with the list backing answering the way
// ca.ListCommonNames does — the full common names, in an order flipped on every
// other call. The cert map that list reads has no order of its own: Go randomises
// map iteration, so the same CA answers `authority list` in a new order each time.
func authorityHandlers(t *testing.T, names []string) *userhierarchyauthority.Handlers {
	t.Helper()
	root := access.NewRootAuthority(listDomain)
	for _, n := range names {
		fn, err := access.ParseCommonNameToFullNameStrict(n+"."+listDomain, listDomain)
		if err != nil {
			t.Fatalf("parse %q: %v", n, err)
		}
		if _, err := root.CreateLeafDescendant(fn, true); err != nil {
			t.Fatalf("create %q: %v", n, err)
		}
	}
	calls := 0
	return &userhierarchyauthority.Handlers{
		Root:   root,
		Domain: listDomain,
		Authorities: func() ([]string, error) {
			out := make([]string, 0, len(names))
			for _, n := range names {
				out = append(out, n+"."+listDomain)
			}
			if calls%2 == 1 {
				slices.Reverse(out)
			}
			calls++
			return out, nil
		},
	}
}

func listedNames(t *testing.T, h *userhierarchyauthority.Handlers) []string {
	t.Helper()
	resp, err := h.List(context.Background(), &pbaccess.ResourceUserHierarchyAuthorityActionListArgsDTO{})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	out := make([]string, 0, len(resp.Items))
	for _, it := range resp.Items {
		out = append(out, it.AuthorityName)
	}
	return out
}

// Every generated store answers `list` sorted by its key; the authority list reads
// its names out of the CA cert map and has to do the same, or `authority list` — and
// the `cli --dump` built on it — puts the same entries in a different order on each
// call, so it cannot be diffed against the previous answer.
func TestAuthorityListIsSortedByName(t *testing.T) {
	names := []string{"metrics.dp.system", "gpu1.net.dp.system", "a.ca.admin"}
	h := authorityHandlers(t, names)

	first := listedNames(t, h)
	second := listedNames(t, h)
	if !slices.Equal(first, second) {
		t.Fatalf("two lists of one unchanged CA differ: %v then %v", first, second)
	}
	want := make([]string, 0, len(names))
	for _, n := range names {
		want = append(want, n+"."+listDomain)
	}
	slices.Sort(want)
	if !slices.Equal(first, want) {
		t.Fatalf("list = %v, want it ordered by authority_name (%v)", first, want)
	}
}

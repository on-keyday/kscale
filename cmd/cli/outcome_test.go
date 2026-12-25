package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/on-keyday/kscale/client"
)

// What --apply prints for one entry.
func TestWriteOutcome(t *testing.T) {
	for _, tc := range []struct {
		r    client.ApplyResult
		want string
	}{
		{client.ApplyResult{Output: `{"pushed_to": ["w1"]}`}, "apply container: OK\n"},
		// An older control plane reports no delivery: nothing is said of it.
		{client.ApplyResult{Output: `{"name": "web"}`}, "apply container: OK\n"},
		{client.ApplyResult{Output: `{"pushed_to": ["w1"], "pending_on": ["w2", "w3"]}`}, "apply container: OK, pending on 2 node(s) that do not have it yet: w2, w3\n"},
		{client.ApplyResult{Output: `{"apply_warnings": ["sent to no node yet"]}`}, "apply container: OK\n  warning: sent to no node yet\n"},
		{client.ApplyResult{Output: `{"pending_on": ["w2"]}`, Err: errors.New("boom")}, "apply container: FAILED: boom\n"},
	} {
		tc.r.Resource = "container"
		var b strings.Builder
		if writeOutcome(&b, "apply", tc.r); b.String() != tc.want {
			t.Errorf("%+v: printed %q, want %q", tc.r, b.String(), tc.want)
		}
	}
}

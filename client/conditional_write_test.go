package client

import (
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/on-keyday/kscale/desiredstate"
)

// A write with a precondition never reaches a control plane that would ignore it: it is
// refused and changes nothing. Without a precondition such a control plane is written to
// as before.
func TestConditionalWriteToAnOlderControlPlane(t *testing.T) {
	ctx, src, st := startSetCPWith(t, true)
	apply := map[string]string{"name": "agent/a", "text": "first"}
	if _, err := DispatchResource(ctx, src, "agent-memory", "apply", apply); err != nil {
		t.Fatalf("unconditional apply: %v", err)
	}
	for _, c := range []struct {
		action string
		args   map[string]string
	}{
		{"apply", map[string]string{"name": "agent/a", "text": "second", "expect_absent": "true"}},
		{"apply", map[string]string{"name": "agent/a", "text": "second", "expect_revision": "7"}},
		{"delete", map[string]string{"name": "agent/a", "expect_revision": "7"}},
	} {
		if _, err := DispatchResource(ctx, src, "agent-memory", c.action, c.args); !errors.Is(err, desiredstate.ErrNoPreconditions) {
			t.Errorf("%s %v: %v, want ErrNoPreconditions", c.action, c.args, err)
		}
		if l := memoryList(st); len(l) != 1 || l[0].Text != "first" {
			t.Fatalf("%s %v changed the store: %+v", c.action, c.args, l)
		}
	}
	if _, err := ApplySetConfig(ctx, src, "a", []byte(mtuDoc("l4lb-1", "1500"))); !errors.Is(err, desiredstate.ErrNoPreconditions) {
		t.Errorf("set apply: %v, want ErrNoPreconditions", err)
	}
	if len(mtuNodes(st)) != 0 || len(setList(st)) != 0 {
		t.Errorf("a refused set apply wrote %v, %v", mtuNodes(st), setList(st))
	}
	if _, err := DispatchResource(ctx, src, "agent-memory", "delete", map[string]string{"name": "agent/a"}); err != nil || len(memoryList(st)) != 0 {
		t.Errorf("unconditional delete: %v", err)
	}
}

// Through the gate of a current control plane a precondition is checked, and a failed one
// is a conflict to the client.
func TestConditionalWriteThroughTheGate(t *testing.T) {
	ctx, src, st := startSetCP(t)
	write := func(action string, args map[string]string) error {
		args["name"] = "agent/a"
		_, err := DispatchResource(ctx, src, "agent-memory", action, args)
		return err
	}
	if err := write("apply", map[string]string{"text": "1", "expect_absent": "true"}); err != nil {
		t.Fatal(err)
	}
	if err := write("apply", map[string]string{"text": "2", "expect_absent": "true"}); !desiredstate.IsConflict(err) {
		t.Fatalf("second create: %v, want a conflict", err)
	}
	stale := strconv.FormatUint(memoryList(st)[0].Revision, 10)
	if err := write("apply", map[string]string{"text": "3", "expect_revision": stale}); err != nil {
		t.Fatal(err)
	}
	if err := write("delete", map[string]string{"expect_revision": stale}); !desiredstate.IsConflict(err) {
		t.Fatalf("delete at a stale revision: %v, want a conflict", err)
	}
	if l := memoryList(st); len(l) != 1 || l[0].Text != "3" {
		t.Fatalf("store: %+v", l)
	}
}

// A conditional write whose push fails is stored; the error says at which revision, and
// a retry that expects it goes through.
func TestRetryAfterAFailedPush(t *testing.T) {
	ctx, src, st := startSetCP(t)
	st.mtu.ConfirmPush = func(uint64) error { return errors.New("push failed") }
	args := map[string]string{"node": "l4lb-1", "mtu": "1500", "expect_absent": "true"}
	_, err := DispatchResource(ctx, src, "mtu", "apply", args)
	rev := strconv.FormatUint(st.mtu.Desired()[0].Revision, 10)
	if err == nil || !strings.Contains(err.Error(), "push failed") || !strings.Contains(err.Error(), "at revision "+rev) {
		t.Fatalf("error %v, want the push's, with revision %s", err, rev)
	}
	st.mtu.ConfirmPush = nil
	delete(args, "expect_absent")
	args["expect_revision"] = rev
	if _, err := DispatchResource(ctx, src, "mtu", "apply", args); err != nil {
		t.Fatalf("retry: %v", err)
	}
}

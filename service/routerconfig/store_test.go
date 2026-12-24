package routerconfig

import (
	"context"
	"strings"
	"testing"

	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

type (
	applyArgs = pbaccess.ResourceRouterConfigActionApplyArgsDTO
	delArgs   = pbaccess.ResourceRouterConfigActionDeleteArgsDTO
)

func mustApply(t *testing.T, h *Handlers, req *applyArgs, wantStatus string) {
	t.Helper()
	resp, err := h.Apply(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.SecretStatus != wantStatus {
		t.Fatalf("secret_status = %q, want %q", resp.SecretStatus, wantStatus)
	}
}

func stored(t *testing.T, h *Handlers) *pbaccess.ResourceRouterConfigActionGetResponseDTO {
	t.Helper()
	d := h.Desired()
	if len(d) != 1 {
		t.Fatalf("%d entries, want 1", len(d))
	}
	return d[0]
}

func TestPasswordSetKeptAndCleared(t *testing.T) {
	h := New()
	mustApply(t, h, &applyArgs{Node: "r1", Hostname: "198.51.100.1", Username: "admin"}, "password=none")
	if p := stored(t, h).Password; p != "" {
		t.Fatalf("password %q", p)
	}
	mustApply(t, h, &applyArgs{Node: "r1", Hostname: "198.51.100.1", Username: "admin", Password: "one"}, "password=set")
	mustApply(t, h, &applyArgs{Node: "r1", Hostname: "198.51.100.1", Username: "other"}, "password=kept")
	if d := stored(t, h); d.Password != "one" || d.Username != "other" {
		t.Fatalf("after an apply without the password: %+v", d)
	}
	mustApply(t, h, &applyArgs{Node: "r1", Hostname: "198.51.100.1", Password: "two"}, "password=set")

	if _, err := h.Delete(context.Background(), &delArgs{Node: "r1"}); err != nil {
		t.Fatal(err)
	}
	if raw, err := h.Snapshot(); err != nil || strings.Contains(string(raw), "two") {
		t.Fatalf("the deleted password is still persisted: %s (%v)", raw, err)
	}
	mustApply(t, h, &applyArgs{Node: "r1", Hostname: "198.51.100.1", Username: "admin"}, "password=none")
	if p := stored(t, h).Password; p != "" {
		t.Fatalf("the deleted password %q came back", p)
	}
}

// Who does not know the password must not be able to have it sent to another host.
func TestPasswordIsNotKeptForAnotherHost(t *testing.T) {
	h := New()
	pushes := 0
	h.OnChange(func() { pushes++ })
	mustApply(t, h, &applyArgs{Node: "r1", Hostname: "198.51.100.1", Password: "one"}, "password=set")
	before, gen := *stored(t, h), h.Generation()
	for _, host := range []string{"203.0.113.9", ""} {
		_, err := h.Apply(t.Context(), &applyArgs{Node: "r1", Hostname: host})
		if err == nil || !strings.Contains(err.Error(), "hostname changes") || strings.Contains(err.Error(), "one") {
			t.Fatalf("hostname %q without the password: %v", host, err)
		}
	}
	if d := stored(t, h); d.Hostname != before.Hostname || d.Password != "one" || d.Revision != before.Revision || h.Generation() != gen || pushes != 1 {
		t.Fatalf("a refused apply changed the store: %+v, %d pushes", d, pushes)
	}
	mustApply(t, h, &applyArgs{Node: "r1", Hostname: "203.0.113.9", Password: "new"}, "password=set")

	// Without a stored password there is nothing to hand over.
	mustApply(t, h, &applyArgs{Node: "r2", Hostname: "198.51.100.1"}, "password=none")
	mustApply(t, h, &applyArgs{Node: "r2", Hostname: "203.0.113.9"}, "password=none")
}

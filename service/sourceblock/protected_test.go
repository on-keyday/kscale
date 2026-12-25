package sourceblock

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

type routes []*pbaccess.ResourceL4RouteActionGetResponseDTO

func (r *routes) desired() []*pbaccess.ResourceL4RouteActionGetResponseDTO { return *r }

// Whoever an l4_route admits by address keeps the way in: a block that covers the whole
// entry is refused, one inside a wider entry is not.
func TestAdmittedSourcesAreProtected(t *testing.T) {
	rs := &routes{
		{Name: "ssh", Port: "tcp:2222", AllowSources: []string{"203.0.113.7", "2001:db8:ad::/48", "::ffff:192.0.2.9"}},
		{Name: "web", Port: "tcp:8443", AllowSources: []string{"0.0.0.0/0", "192.0.2.128/25"}, DenySources: []string{"192.0.2.128/25"}},
	}
	protected := Protect(nil, rs.desired).Now()
	for p, want := range map[string]string{
		"203.0.113.7/32":       `l4_route "ssh"`,
		"203.0.0.0/16":         `203.0.113.7/32`,
		"192.0.2.9/32":         `l4_route "ssh"`,
		"2001:db8::/32":        `2001:db8:ad::/48`,
		"2001:db8:ad::/48":     `l4_route "ssh"`,
		"203.0.113.8/32":       "",
		"2001:db8:ad:1::1/128": "", // inside a wider entry
		"192.0.2.128/25":       "", // admitted and denied: it does not get in
	} {
		err := CheckPrefix(netip.MustParsePrefix(p), protected)
		if (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("CheckPrefix(%s) = %v, want %q", p, err, want)
		}
	}
}

// A source admitted after it was blocked: a verdict on it ends, a declared block stays in
// force, since it covers other sources and ports, and diff says so.
func TestAdmittedAfterTheBlock(t *testing.T) {
	c := &clock{t: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	rs := &routes{}
	s := &Service{Handlers: New(), Protected: Protect(nil, rs.desired), Now: c.now}
	s.FromNodes = NewVerdicts(s.Protected, func() map[uint32]bool { return map[uint32]bool{3: true} })
	if err := apply(s, "203.0.113.0/24", "1h", "scan"); err != nil {
		t.Fatal(err)
	}
	s.report(nodeA, in(c, "192.0.2.1", time.Hour))
	wantPushed(t, s, "203.0.113.0/24@01:00", "192.0.2.1/32@01:00")

	*rs = routes{{Name: "ssh", Port: "tcp:2222", AllowSources: []string{"203.0.113.7", "192.0.2.1"}}}
	wantPushed(t, s, "203.0.113.0/24@01:00") // without the node being read again
	if entries, _ := s.listed(t); len(entries) != 1 || !strings.Contains(entries[0], "not pushed") {
		t.Errorf("verdicts %q", entries)
	}
	d, err := s.Diff(context.Background(), &pbaccess.ResourceSourceBlockActionDiffArgsDTO{})
	if err != nil || len(d.Entries) != 1 || !strings.Contains(d.Entries[0], `in force: 203.0.113.0/24: covers 203.0.113.7/32, which l4_route "ssh" admits`) {
		t.Errorf("diff %q, %v", d.Entries, err)
	}
	if err := apply(s, "203.0.113.0/24", "2h", "scan"); err == nil {
		t.Error("applied again over the admitted source")
	}
}

// Apply warns while nothing says who may not be cut off, and stores no warning.
func TestApplyWarnsWhenNothingIsProtected(t *testing.T) {
	ctx := context.Background()
	c := &clock{t: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	open := &routes{{Name: "ssh", Port: "tcp:2222"}, {Name: "db", Port: "tcp:5432", AllowSources: []string{"192.0.2.1"}}}
	wide := &routes{{Name: "ssh", Port: "tcp:2222", AllowSources: []string{"203.0.0.0/8"}}}
	ranges := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	for name, tc := range map[string]struct {
		protected ProtectedFunc
		want      bool
	}{
		"open route":              {Protect(nil, open.desired), true},
		"open route, range given": {Protect(ranges, open.desired), false},
		"inside a wide entry":     {Protect(nil, wide.desired), true},
		"no route":                {Protect(nil, (&routes{}).desired), false},
		"unset":                   {nil, false},
	} {
		s := &Service{Handlers: New(), Protected: tc.protected, Now: c.now}
		resp, err := s.Apply(ctx, &pbaccess.ResourceSourceBlockActionApplyArgsDTO{Prefix: "203.0.113.0/24", ExpiresAt: "1h", Reason: "scan"})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		warned := slices.ContainsFunc(resp.ApplyWarnings, func(w string) bool {
			return strings.Contains(w, "ssh let in sources of") && strings.Contains(w, "203.0.113.0/24")
		})
		if warned != tc.want || len(resp.ApplyWarnings) > 1 {
			t.Errorf("%s: warnings %q", name, resp.ApplyWarnings)
		}
		if it := s.Handlers.Desired()[0]; len(it.ApplyWarnings) != 0 {
			t.Errorf("%s: stored with %q", name, it.ApplyWarnings)
		}
		// A failed push must not hide the warning: the client drops the response.
		s.ConfirmPush = func(uint64) error { return errors.New("push failed") }
		_, err = s.Apply(ctx, &pbaccess.ResourceSourceBlockActionApplyArgsDTO{Prefix: "203.0.113.0/24", ExpiresAt: "1h", Reason: "scan"})
		if err == nil || !strings.Contains(err.Error(), "push failed") || strings.Contains(err.Error(), "ssh let in") != tc.want {
			t.Errorf("%s: failed push: %v", name, err)
		}
	}
}

package rolebinding

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/on-keyday/kscale/access"
	"github.com/on-keyday/kscale/access/audit"
	"github.com/on-keyday/kscale/access/predefined"
	"github.com/on-keyday/kscale/desiredstate"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

const (
	domain = "kscale.local"
	deploy = "deploy.manager.ca.admin." + domain
	other  = "other.manager.ca.admin." + domain
)

var start = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

type clock struct{ t time.Time }

func newService() (*Service, *clock) {
	c := &clock{t: start}
	return &Service{Handlers: New(), Domain: domain, Now: func() time.Time { return c.t }, Logger: slog.New(slog.DiscardHandler)}, c
}

func bind(s *Service, name, cn, role, expires string) error {
	_, err := s.Apply(context.Background(), &pbaccess.ResourceRoleBindingActionApplyArgsDTO{
		Name: name, CommonName: cn, GrantRole: role, ExpiresAt: expires, Reason: "test"})
	return err
}

func unbind(s *Service, name string) error {
	_, err := s.Delete(context.Background(), &pbaccess.ResourceRoleBindingActionDeleteArgsDTO{Name: name})
	return err
}

func wantRoles(t *testing.T, s *Service, cn, app string, want ...string) {
	t.Helper()
	if got := s.RolesOf(cn, app); !slices.Equal(got, want) {
		t.Errorf("roles of %s (%s) = %v, want %v", cn, app, got, want)
	}
}

func TestRolesOf(t *testing.T) {
	s, c := newService()
	wantRoles(t, s, deploy, "monitor", "monitor") // no binding: the app alone, as before

	for _, b := range [][3]string{{"a", "node_drainer", "1h"}, {"b", "node_drainer", Never}, {"c", "viewer", "2h"}, {"d", "monitor", Never}} {
		if err := bind(s, b[0], deploy, b[1], b[2]); err != nil {
			t.Fatal(err)
		}
	}
	wantRoles(t, s, deploy, "monitor", "monitor", "node_drainer", "viewer")
	wantRoles(t, s, other, "monitor", "monitor")
	// A certificate name in another spelling is another certificate.
	wantRoles(t, s, strings.ToUpper(deploy), "monitor", "monitor")

	if err := unbind(s, "b"); err != nil {
		t.Fatal(err)
	}
	wantRoles(t, s, deploy, "monitor", "monitor", "node_drainer", "viewer") // still by "a"
	c.t = start.Add(time.Hour)                                              // "a" ends at this instant
	wantRoles(t, s, deploy, "monitor", "monitor", "viewer")
}

func TestApplyRefuses(t *testing.T) {
	s, c := newService()
	for _, tc := range []struct{ name, cn, role, expires, reason, want string }{
		{"x", deploy, "admin", Never, "r", `grant_role "admin" cannot be granted`},
		{"x", deploy, "root_issuer_bot", Never, "r", "cannot be granted"},
		{"x", deploy, "popcache", Never, "r", "cannot be granted"},
		{"x", deploy, "Monitor", Never, "r", "cannot be granted"},
		{"x", deploy, "", Never, "r", "cannot be granted"},
		{"x", "node1.popcache.dp.system." + domain, "monitor", Never, "r", "no effect elsewhere"},
		{"x", "manager.ca.admin." + domain, "monitor", Never, "r", "no effect elsewhere"},
		{"x", "*.manager.ca.admin." + domain, "monitor", Never, "r", "no patterns"},
		{"x", ".manager.ca.admin." + domain, "monitor", Never, "r", "no patterns"},
		{"x", "deploy.manager.ca.admin.example", "monitor", Never, "r", "invalid common name"},
		{"x", "Deploy.manager.ca.admin." + domain, "monitor", Never, "r", "lower case"},
		{"x", deploy, "monitor", "", "r", "expires_at is required"},
		{"x", deploy, "monitor", "-1h", "r", "not in the future"},
		{"x", deploy, "monitor", "2026-11-30T00:00:00Z", "r", "not in the future"},
		{"x", deploy, "monitor", "9999-12-31T23:59:59-01:00", "r", "year 9999"},
		{"x", deploy, "monitor", "tomorrow", "r", "want an RFC 3339"},
		{"x", deploy, "monitor", Never, " ", "reason is required"},
		{"x", deploy, "monitor", Never, strings.Repeat("r", MaxReasonLen+1), "longer"},
		{"", deploy, "monitor", Never, "r", "name"},
		{"a b", deploy, "monitor", Never, "r", "name"},
	} {
		_, err := s.Apply(context.Background(), &pbaccess.ResourceRoleBindingActionApplyArgsDTO{
			Name: tc.name, CommonName: tc.cn, GrantRole: tc.role, ExpiresAt: tc.expires, Reason: tc.reason})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%+v: err = %v, want %q", tc, err, tc.want)
		}
	}
	if n := len(s.Handlers.store); n != 0 {
		t.Errorf("%d refused bindings were stored", n)
	}
	// The last time that can be stored is accepted: it reads back and grants its role.
	if err := bind(s, "last", deploy, "viewer", "9999-12-31T23:59:59Z"); err != nil {
		t.Fatalf("9999-12-31T23:59:59Z: %v", err)
	}
	got := s.Handlers.store["last"].ExpiresAt
	if got != "9999-12-31T23:59:59Z" {
		t.Errorf("stored %q, want 9999-12-31T23:59:59Z", got)
	}
	if gone, err := expired(got, start); err != nil || gone {
		t.Errorf("expired(%q) at the start = %v, %v: want it to read back and not be expired", got, gone, err)
	}
	wantRoles(t, s, deploy, "monitor", "monitor", "viewer")
	// The same wall clock time in a zone behind UTC is in the year 10000 in UTC: it is
	// refused, not stored as a time nothing can read back.
	if err := bind(s, "last", deploy, "viewer", "9999-12-31T23:59:59-01:00"); err == nil {
		t.Error("9999-12-31T23:59:59-01:00 was accepted: it stores 10000-01-01T00:59:59Z, which time.Parse refuses")
	}
	if _, ok := s.Handlers.store["last"]; !ok {
		t.Fatal("the accepted boundary binding is gone")
	}
	// It is not gone early, and it does end at its own instant: a binding stored at the end
	// of year 9999 is one the sweep can delete, not one that lingers unreadable.
	s.removeExpired(context.Background())
	if _, ok := s.Handlers.store["last"]; !ok {
		t.Fatal("the boundary binding was removed before its expiry")
	}
	c.t = time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)
	var log strings.Builder
	s.Changes = audit.NewLoggerAudit(&log)
	s.removeExpired(context.Background())
	if want := "resource=role_binding action=delete key=last/" + deploy + "/viewer/9999-12-31T23:59:59Z outcome=allowed cause=expired"; !strings.Contains(log.String(), want) {
		t.Errorf("the record of the deletion lacks %q: %s", want, log.String())
	}
	if _, ok := s.Handlers.store["last"]; ok {
		t.Error("the boundary binding did not end at its expiry")
	}
	c.t = start
	if err := bind(s, "x", deploy, "monitor", "8h"); err != nil {
		t.Fatal(err)
	}
	if got := s.Handlers.store["x"].ExpiresAt; got != "2026-12-01T08:00:00Z" {
		t.Errorf("stored expiry %q", got)
	}
}

// What reached the store without Apply grants nothing Apply would refuse.
func TestStoredEntriesAreCheckedAgain(t *testing.T) {
	s, _ := newService()
	node := "node1.popcache.dp.system." + domain
	raw, _ := json.Marshal(map[string]*pbaccess.ResourceRoleBindingActionGetResponseDTO{
		"admin":  {Name: "admin", CommonName: deploy, GrantRole: "admin", ExpiresAt: Never},
		"node":   {Name: "node", CommonName: node, GrantRole: "monitor", ExpiresAt: Never},
		"noend":  {Name: "noend", CommonName: deploy, GrantRole: "viewer", ExpiresAt: ""},
		"past":   {Name: "past", CommonName: deploy, GrantRole: "node_drainer", ExpiresAt: "2026-11-30T00:00:00Z"},
		"broken": nil,
		"good":   {Name: "good", CommonName: other, GrantRole: "node_drainer", ExpiresAt: Never},
	})
	if err := s.Restore(raw); err != nil {
		t.Fatal(err)
	}
	wantRoles(t, s, deploy, "monitor", "monitor")
	wantRoles(t, s, node, "popcache", "popcache")
	wantRoles(t, s, other, "monitor", "monitor", "node_drainer")
	s.removeExpired(context.Background())
	if _, ok := s.Handlers.store["past"]; ok {
		t.Error("the expired entry is still stored")
	}
}

func TestSessionsAreClosedWhenAUsedRoleEnds(t *testing.T) {
	s, c := newService()
	var closed []string
	track := func(name, cn string) *Session {
		return s.Track(cn, "monitor", func(string) { closed = append(closed, name) })
	}
	used, idle, unbound, gone := track("used", deploy), track("idle", deploy), track("unbound", other), track("gone", deploy)
	expect := func(when string, want ...string) {
		t.Helper()
		slices.Sort(closed)
		if !slices.Equal(closed, want) {
			t.Errorf("%s: closed %v, want %v", when, closed, want)
		}
		closed = nil
	}
	used.Roles()
	unbound.Roles()
	if err := bind(s, "a", deploy, "node_drainer", Never); err != nil {
		t.Fatal(err)
	}
	expect("a role added")
	if !slices.Contains(used.Roles(), "node_drainer") {
		t.Fatal("a connection that was up does not get the role")
	}
	gone.Roles()
	gone.Release()
	if err := bind(s, "b", deploy, "node_drainer", "1h"); err != nil {
		t.Fatal(err)
	}
	if err := unbind(s, "a"); err != nil {
		t.Fatal(err)
	}
	expect("one of two bindings deleted")
	c.t = start.Add(time.Hour)
	s.Sweep()
	expect("the other one expired", "used")
	s.Sweep()
	expect("a second sweep")

	// The entry is given to another identity: the first one loses the role.
	if err := bind(s, "a", deploy, "viewer", Never); err != nil {
		t.Fatal(err)
	}
	idle.Roles()
	if err := bind(s, "a", other, "viewer", Never); err != nil {
		t.Fatal(err)
	}
	expect("the binding moved", "idle")
	unbound.Roles()
	if err := unbind(s, "a"); err != nil {
		t.Fatal(err)
	}
	expect("the only binding deleted: closed before Delete returned", "unbound")
}

func TestRunEndsExpiredBindings(t *testing.T) {
	s, _ := newService()
	s.Now = nil
	if err := bind(s, "a", deploy, "viewer", "2s"); err != nil {
		t.Fatal(err)
	}
	closed := make(chan string, 1)
	s.Track(deploy, "monitor", func(r string) { closed <- r }).Roles()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Run(ctx, 20*time.Millisecond)
	select {
	case r := <-closed:
		if r != SessionClosed {
			t.Errorf("reason %q", r)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the connection was not closed at the expiry")
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if l, _ := s.List(ctx, nil); len(l.Items) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the expired binding is still listed")
		}
	}
}

// Apply and Delete report a change that may not survive a restart, and a precondition
// that does not hold changes nothing.
func TestFlushAndPrecondition(t *testing.T) {
	s, _ := newService()
	flushes, flushErr := 0, error(nil)
	s.Flush = func(context.Context) error { flushes++; return flushErr }
	if err := bind(s, "a", deploy, "viewer", Never); err != nil || flushes != 1 {
		t.Fatalf("apply: %v, %d flushes", err, flushes)
	}
	if _, err := s.Delete(context.Background(), &pbaccess.ResourceRoleBindingActionDeleteArgsDTO{Name: "a", ExpectRevision: 1}); !errors.Is(err, desiredstate.ErrConflict) || flushes != 1 {
		t.Fatalf("delete at another revision: %v, %d flushes", err, flushes)
	}
	flushErr = errors.New("disk full")
	if err := unbind(s, "a"); !errors.Is(err, flushErr) {
		t.Fatalf("delete: %v", err)
	}
	wantRoles(t, s, deploy, "monitor", "monitor")
}

// Whatever a binding grants, its holder cannot raise its rights with it: not one
// grantable role passes a gate that hands out rights, secrets or a shell. And every
// one of them appears in a policy, so that a binding is not without effect.
func TestGrantableRolesCannotEscalate(t *testing.T) {
	root := access.NewRootAuthority(domain)
	fn, err := access.ParseCommonNameToFullNameStrict(deploy, domain)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := root.CreateLeafDescendant(fn, true)
	if err != nil {
		t.Fatal(err)
	}
	// The roots the policies name, so that a refusal is about the role.
	for _, p := range [][]string{{"system", "dp", "l4lb", "n"}, {"system", "dp", "popcache", "n"}, {"system", "metrics", "prometheus", "n"}} {
		if _, err := root.CreateLeafDescendant(access.NewFullName(p), true); err != nil {
			t.Fatal(err)
		}
	}
	ctrl := access.NewAccessController(predefined.PolicyMap)
	appName := "admin" // the app a bootstrap token is asked for
	allowed := func(roles []string, resource, action string) bool {
		user := access.NewUserContext(leaf, []access.Attribute{
			access.NewAttribute("application", roles[0]),
			access.NewAttribute("roles", roles),
			access.NewAttributeManager("login_time", []access.Attribute{access.NewAttribute("since", time.Duration(0))}),
		})
		env := access.NewEnvironment([]access.Attribute{
			access.NewAuthorityAttributeMapper(root),
			access.NewAttributeManager("args", []access.Attribute{
				// bootstrap_token issue, authority create
				access.NewAttribute("duration", time.Minute),
				access.NewAttribute("expires_period", time.Hour),
				access.NewAttribute("appName", appName),
				access.NewAttribute("domain", "manager.ca.admin."+domain),
				access.NewAttribute("authority_name", "x.manager.ca.admin"),
			}),
		})
		return ctrl.CanAccess(access.NewContextCollector().CollectUser(user).CollectEnvironment(env).
			CollectResource(predefined.ResourceMap()[resource]).CollectAction(access.NewAction(action, nil)).
			Build(context.Background(), audit.NewLoggerAudit(io.Discard))) == nil
	}
	for _, a := range [][2]string{
		{"role_binding", "apply"}, {"role_binding", "delete"},
		{"bootstrap_token", "issue"},
		{"user_hierarchy_authority", "create"}, {"user_hierarchy_authority", "apply"},
		{"certificate", "delete"},
		{"control_plane", "backup"},
		{"workload_secret", "apply"},
		{"node_file", "apply"}, {"container", "apply"}, {"dp_object", "apply"},
		{"remote_shell", "cplane_execute_command"}, {"remote_shell", "dp_execute_command"},
	} {
		if !allowed([]string{"admin"}, a[0], a[1]) {
			t.Errorf("admin is refused %s %s: the check below proves nothing", a[0], a[1])
		}
		if allowed(append([]string{"x"}, Grantable()...), a[0], a[1]) {
			t.Errorf("the grantable roles %v together may %s %s", Grantable(), a[0], a[1])
		}
	}
	for _, a := range []string{"list", "get", "drain", "undrain"} {
		if !allowed([]string{"x", "node_drainer"}, "dataplane_node", a) {
			t.Errorf("node_drainer is refused dataplane_node %s", a)
		}
	}
	for _, a := range []string{"start", "stop"} {
		if allowed([]string{"x", "node_drainer"}, "dataplane_node", a) {
			t.Errorf("node_drainer may %s a node", a)
		}
	}

	// docs/role-binding.md: an identity enrolled as "metrics" under a manager name has
	// no rights of its own, and a token for it can be issued.
	for resource, actions := range predefined.PolicyMap {
		for action := range actions {
			if resource != "session_management" && allowed([]string{"metrics"}, resource, action) {
				t.Errorf("metrics under %s may %s %s", deploy, resource, action)
			}
		}
	}
	appName = "metrics"
	if !allowed([]string{"admin"}, "bootstrap_token", "issue") {
		t.Error("an admin cannot issue a metrics token for a manager name")
	}

	var policies strings.Builder
	entries, err := os.ReadDir("../../access/defs/policy")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		b, err := os.ReadFile("../../access/defs/policy/" + e.Name())
		if err != nil {
			t.Fatal(err)
		}
		policies.Write(b)
	}
	for _, r := range Grantable() {
		if !strings.Contains(policies.String(), "list_contains `"+r+"`") {
			t.Errorf("no policy mentions the grantable role %q", r)
		}
	}
}

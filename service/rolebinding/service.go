// Package rolebinding is the role_binding resource: a role an identity holds
// besides the one its certificate carries. The generated store holds the
// declarations; this file checks them, resolves an identity's roles for the ABAC
// gate, and closes the connections that made requests with a role they no longer hold.
package rolebinding

import (
	"context"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/on-keyday/kscale/access"
	"github.com/on-keyday/kscale/access/audit"
	pb "github.com/on-keyday/kscale/protobuf/proto"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

// grantable are the roles a binding may grant. A role is added here on purpose, not
// because a policy mentions it: a role that can write bindings, issue bootstrap
// tokens or run commands (admin) must stay out, or the holder of a binding could
// raise its own rights, and so could whoever can write the control plane's store
// (a restored backup included). The dataplane roles are out because no policy
// gives them anything under the authority a binding is limited to.
var grantable = []string{"monitor", "node_drainer", "viewer"}

// Grantable returns the roles a binding may grant.
func Grantable() []string { return slices.Clone(grantable) }

// Never is the expires_at of a binding that stays until it is deleted.
const Never = "never"

// MaxReasonLen bounds the reason.
const MaxReasonLen = 256

// SessionClosed is the reason given to a connection closed because it made requests
// while it held a role it no longer holds.
const SessionClosed = "role binding ended"

// flushTimeout bounds the wait for a change to be on disk.
const flushTimeout = 10 * time.Second

var (
	nameRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	labelRE = regexp.MustCompile(`^[a-z0-9_-]+$`)
)

// Service is the role_binding business handler and the source of the roles of every
// authenticated connection.
type Service struct {
	*Handlers
	// Domain is the CA domain the common names end in.
	Domain string
	// Flush, if set, returns when the stored state is on disk
	// (desiredstate.Manager.Flush). Without it, a binding deleted just before the
	// control plane stops could be back after its restart.
	Flush  func(context.Context) error
	Logger *slog.Logger
	// Changes records the deletion of expired bindings; nil = not recorded.
	Changes audit.ChangeAudit
	// Now is the clock (time.Now when nil).
	Now func() time.Time

	mu       sync.Mutex
	sessions map[*Session]struct{}
}

var _ pb.RoleBindingServiceServer = (*Service)(nil)

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Service) logger() *slog.Logger {
	if s.Logger != nil {
		return s.Logger
	}
	return slog.Default()
}

// checkCommonName accepts the CommonName of one identity under
// manager.ca.admin.<domain>. Every policy a grantable role appears in asks for that
// authority, so a binding for any other name (a dataplane node) could do nothing.
// Certificates are matched byte for byte, while the authority tree ignores case: a
// name in another spelling is refused rather than left without effect.
func checkCommonName(cn, domain string) error {
	fn, err := access.ParseCommonNameToFullNameStrict(cn, domain)
	if err != nil {
		return err
	}
	if len(fn.Names) < 4 || !slices.Equal(fn.Names[:3], []string{"admin", "ca", "manager"}) {
		return fmt.Errorf("common_name %q: want <name>.manager.ca.admin.%s (a role has no effect elsewhere)", cn, domain)
	}
	for _, l := range fn.Names {
		if !labelRE.MatchString(l) {
			return fmt.Errorf("common_name %q: %q is not a name (one identity per binding, no patterns)", cn, l)
		}
	}
	if fn.CommonName()+"."+domain != cn {
		return fmt.Errorf("common_name %q: write it in lower case", cn)
	}
	return nil
}

func checkRole(role string) error {
	if !slices.Contains(grantable, role) {
		return fmt.Errorf("grant_role %q cannot be granted by a binding (one of %s)", role, strings.Join(grantable, ", "))
	}
	return nil
}

// parseExpiry reads expires_at as apply takes it and returns it as it is stored.
func parseExpiry(v string, now time.Time) (string, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", fmt.Errorf("expires_at is required (an RFC 3339 time, a duration such as 8h, or %q)", Never)
	}
	if v == Never {
		return Never, nil
	}
	var t time.Time
	if d, err := time.ParseDuration(v); err == nil {
		t = now.Add(d)
	} else if t, err = time.Parse(time.RFC3339, v); err != nil {
		return "", fmt.Errorf("expires_at %q: want an RFC 3339 time, a duration such as 8h, or %q", v, Never)
	}
	// Stored to the second: check what is stored.
	t = t.UTC().Truncate(time.Second)
	// A stored expires_at is read back with time.Parse(time.RFC3339), which takes a four
	// digit year: an instant past the end of year 9999 would be stored as a time nothing can
	// read, so it grants nothing yet the sweep cannot end it either.
	if t.Year() > 9999 {
		return "", fmt.Errorf("expires_at %q is %s in UTC: later than the end of year 9999, which is as far as an expiry is stored", v, t.Format(time.RFC3339))
	}
	if !t.After(now) {
		return "", fmt.Errorf("expires_at %s is not in the future", t.Format(time.RFC3339))
	}
	return t.Format(time.RFC3339), nil
}

// expired reports whether a stored expires_at has passed at now.
func expired(stored string, now time.Time) (bool, error) {
	if stored == Never {
		return false, nil
	}
	t, err := time.Parse(time.RFC3339, stored)
	if err != nil {
		return false, err
	}
	return !t.After(now), nil
}

// Apply refuses a binding for anything but one manager identity, for a role that is
// not grantable, without an expiry (or "never") and without a reason.
func (s *Service) Apply(ctx context.Context, req *pbaccess.ResourceRoleBindingActionApplyArgsDTO) (*pbaccess.ResourceRoleBindingActionApplyResponseDTO, error) {
	if !nameRE.MatchString(req.Name) {
		return nil, fmt.Errorf("role_binding: name %q: want letters, digits, '.', '_' and '-', at most 128", req.Name)
	}
	if err := checkCommonName(req.CommonName, s.Domain); err != nil {
		return nil, fmt.Errorf("role_binding %s: %w", req.Name, err)
	}
	if err := checkRole(req.GrantRole); err != nil {
		return nil, fmt.Errorf("role_binding %s: %w", req.Name, err)
	}
	expires, err := parseExpiry(req.ExpiresAt, s.now())
	if err != nil {
		return nil, fmt.Errorf("role_binding %s: %w", req.Name, err)
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		return nil, fmt.Errorf("role_binding %s: reason is required", req.Name)
	}
	if len(reason) > MaxReasonLen {
		return nil, fmt.Errorf("role_binding %s: reason is longer than %d bytes", req.Name, MaxReasonLen)
	}
	stored := *req
	stored.ExpiresAt, stored.Reason = expires, reason
	resp, err := s.Handlers.Apply(ctx, &stored)
	if err != nil {
		return resp, err
	}
	s.Sweep() // the entry may have given another identity or role until now
	return resp, s.flush(ctx, req.Name)
}

// Delete ends a binding. Connections that made requests with the role are closed before it
// returns; the caller's own is among them if the binding was the caller's.
func (s *Service) Delete(ctx context.Context, req *pbaccess.ResourceRoleBindingActionDeleteArgsDTO) (*pbaccess.ResourceRoleBindingActionDeleteResponseDTO, error) {
	resp, err := s.Handlers.Delete(ctx, req)
	if err != nil {
		return resp, err
	}
	s.Sweep()
	return resp, s.flush(ctx, req.Name)
}

func (s *Service) flush(ctx context.Context, name string) error {
	if s.Flush == nil {
		return nil
	}
	// Not the caller's cancellation: Sweep may just have closed its connection.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), flushTimeout)
	defer cancel()
	if err := s.Flush(ctx); err != nil {
		return fmt.Errorf("role_binding %s: the change is in effect, but not known to be on disk (a restart of the control plane may undo it): %w", name, err)
	}
	return nil
}

// RolesOf returns the roles of an identity now: app, the role in its certificate,
// first, then those bound to commonName. Apply's checks are made again on what is
// stored, so an entry that got into the store some other way (a restored backup, an
// edited file, a binary with other rules) grants nothing Apply would refuse.
func (s *Service) RolesOf(commonName, app string) []string {
	roles := []string{app}
	now := s.now()
	s.Handlers.mu.Lock()
	defer s.Handlers.mu.Unlock()
	for _, b := range s.Handlers.store {
		if b == nil || b.CommonName != commonName || slices.Contains(roles, b.GrantRole) {
			continue
		}
		if checkRole(b.GrantRole) != nil || checkCommonName(b.CommonName, s.Domain) != nil {
			continue
		}
		if gone, err := expired(b.ExpiresAt, now); gone || err != nil {
			continue
		}
		roles = append(roles, b.GrantRole)
	}
	slices.Sort(roles[1:])
	return roles
}

// Session is one authenticated connection.
type Session struct {
	svc             *Service
	commonName, app string
	close           func(reason string)

	mu sync.Mutex
	// used are the roles Roles has returned: what a request of this connection, or
	// a stream still open on it, may have been allowed by. (All it held at the time:
	// the gate does not say which one a policy accepted.)
	used   []string
	closed bool
}

// Track registers a connection of commonName, whose certificate carries app. close is
// called at most once, when Roles has returned a role the connection no longer holds; it must
// not block for long. The caller calls Release when the connection ends.
func (s *Service) Track(commonName, app string, close func(reason string)) *Session {
	sess := &Session{svc: s, commonName: commonName, app: app, close: close}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sessions == nil {
		s.sessions = map[*Session]struct{}{}
	}
	s.sessions[sess] = struct{}{}
	return sess
}

// Release ends the tracking.
func (c *Session) Release() {
	c.svc.mu.Lock()
	defer c.svc.mu.Unlock()
	delete(c.svc.sessions, c)
}

// Roles returns the roles the connection holds now. The gate asks on every request.
func (c *Session) Roles() []string {
	// Under mu together with the note of what was returned: a check that runs after a
	// binding ended either sees the role in used, or ran before a lookup that no
	// longer finds the binding.
	c.mu.Lock()
	defer c.mu.Unlock()
	roles := c.svc.RolesOf(c.commonName, c.app)
	for _, r := range roles {
		if !slices.Contains(c.used, r) {
			c.used = append(c.used, r)
		}
	}
	return roles
}

// lost returns a role the connection has used and no longer holds, once.
func (c *Session) lost() (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || len(c.used) == 0 {
		return "", false
	}
	now := c.svc.RolesOf(c.commonName, c.app)
	for _, r := range c.used {
		if !slices.Contains(now, r) {
			c.closed = true
			return r, true
		}
	}
	return "", false
}

// Sweep closes the connections that made requests with a role they no longer hold. New
// requests are already judged without it; closing also ends what the role had
// opened and the gate does not look at again (a stats or log stream). It returns how
// many it closed.
func (s *Service) Sweep() int {
	s.mu.Lock()
	all := make([]*Session, 0, len(s.sessions))
	for c := range s.sessions {
		all = append(all, c)
	}
	s.mu.Unlock()
	n := 0
	for _, c := range all {
		if role, ok := c.lost(); ok {
			s.logger().Info("closing a connection that made requests with a role it no longer holds", "common_name", c.commonName, "role", role)
			c.close(SessionClosed)
			n++
		}
	}
	return n
}

// removeExpired deletes the stored bindings that have expired, each only if it is
// still the version that expired (a concurrent apply wins).
func (s *Service) removeExpired(ctx context.Context) {
	now := s.now()
	list, err := s.Handlers.List(ctx, &pbaccess.ResourceRoleBindingActionListArgsDTO{})
	if err != nil {
		return
	}
	for _, b := range list.Items {
		if b == nil {
			continue
		}
		if gone, err := expired(b.ExpiresAt, now); !gone || err != nil {
			continue
		}
		if _, err := s.Handlers.Delete(ctx, &pbaccess.ResourceRoleBindingActionDeleteArgsDTO{Name: b.Name, ExpectRevision: b.Revision}); err == nil {
			audit.RecordUngated(s.Changes, audit.ChangeRecord{Resource: "role_binding", Action: "delete",
				Key: b.Name + "/" + b.CommonName + "/" + b.GrantRole + "/" + b.ExpiresAt, Cause: "expired", ExpectRevision: b.Revision})
		}
	}
}

// Run ends expired bindings every interval, until ctx ends: it closes the connections
// that used them and deletes them. (They grant nothing from their expiry on.)
func (s *Service) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.Sweep()
			s.removeExpired(ctx)
		}
	}
}

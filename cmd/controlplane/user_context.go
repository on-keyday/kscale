package main

import (
	"time"

	"github.com/on-keyday/kscale/access"
)

// newUserContext is the caller the ABAC gate judges: its authority, the app of its
// certificate, and its roles. roles is asked on every evaluation, so a role_binding
// takes effect, and stops, without a new connection. It is not asked before (the typed
// constructor would ask once here): the session takes a role it returned for one that
// a request may have been allowed by.
//
// login_time is a structured time attribute so policies can gate on recency via
// $user.login_time.since (the remote_shell policy requires login_time.since < 10s). A
// plain time.Time attribute has no `.since` sub-field, so the policy would never match.
// loginAt is the connection's authentication, so a long-lived admin must reconnect to
// open a shell.
func newUserContext(authority access.Authority, app string, roles func() []string, loginAt time.Time) access.UserContext {
	return access.NewUserContext(authority, []access.Attribute{
		access.NewAttribute("application", app),
		access.NewDynamicAttribute("roles", func() any { return roles() }),
		access.NewAttributeManager("login_time", []access.Attribute{
			access.NewTypedDynamicAttribute("since", func() time.Duration { return time.Since(loginAt) }),
		}),
	})
}

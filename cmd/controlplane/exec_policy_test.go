package main

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/on-keyday/kscale/access"
	"github.com/on-keyday/kscale/access/audit"
	"github.com/on-keyday/kscale/access/predefined"
	"github.com/on-keyday/kscale/peer"
	"github.com/on-keyday/kscale/service"
)

// A shell on the control plane can read the CA key, and one on a node is that node:
// both are the admin's alone, and only right after a login. The viewer and monitor
// certificates live under the same authority (admin.ca.manager) as the admin's, so the
// authority does not tell them apart; the role does.
func TestExecPolicy(t *testing.T) {
	const domain = "kscale.local"
	for _, c := range []struct {
		cn, role string
		loginAge time.Duration
		allowed  bool
	}{
		{"admin.manager.ca.admin." + domain, "admin", 0, true},
		{"admin.manager.ca.admin." + domain, "admin", time.Minute, false},
		{"viewer.manager.ca.admin." + domain, "viewer", 0, false},
		{"monitor.manager.ca.admin." + domain, "monitor", 0, false},
		{"node1.workload.dp.system." + domain, "workload", 0, false},
		{"node1.workload.dp.system." + domain, "admin", 0, false},
	} {
		root := access.NewRootAuthority(domain)
		// The authority the policy refers to exists in every control plane.
		if _, err := root.CreateLeafDescendant(access.NewFullName([]string{"admin", "ca", "manager", "seed"}), true); err != nil {
			t.Fatal(err)
		}
		fn, err := access.ParseCommonNameToFullNameStrict(c.cn, domain)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := root.CreateLeafDescendant(fn, true)
		if err != nil {
			t.Fatal(err)
		}
		// As SetAuthenticate builds it (main.go).
		user := access.NewUserContext(leaf, []access.Attribute{
			access.NewAttribute("application", c.role),
			access.NewAttribute("roles", []string{c.role}),
			access.NewAttributeManager("login_time", []access.Attribute{
				access.NewTypedDynamicAttribute("since", func() time.Duration { return c.loginAge }),
			}),
		})
		gd := service.GateDeps{
			Controller: access.NewAccessController(predefined.PolicyMap),
			Resources:  predefined.ResourceMap(),
			Root:       root,
			Audit:      audit.NewLoggerAudit(io.Discard),
		}
		ctx := peer.WithPeer(context.Background(), peer.NewPeer(nil, access.NewContextCollector().CollectUser(user)))
		for _, action := range []string{"cplane_execute_command", "dp_execute_command"} {
			if err := authorizeExec(ctx, gd, action, nil); (err == nil) != c.allowed {
				t.Errorf("%s as %s, %s after login: %s: err = %v, want allowed = %v", c.cn, c.role, c.loginAge, action, err, c.allowed)
			}
		}
	}
}

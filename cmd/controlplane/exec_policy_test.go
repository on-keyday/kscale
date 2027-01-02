package main

import (
	"context"
	"io"
	"maps"
	"testing"
	"time"

	"github.com/on-keyday/kscale/access"
	"github.com/on-keyday/kscale/access/audit"
	"github.com/on-keyday/kscale/access/policy"
	"github.com/on-keyday/kscale/access/predefined"
	"github.com/on-keyday/kscale/peer"
	"github.com/on-keyday/kscale/service"
)

// A shell on the control plane can read the CA key, and one on a node is that node: no
// predefined policy allows either, not even to the admin right after a login.
func TestExecPolicy(t *testing.T) {
	const domain = "kscale.local"
	for _, c := range []struct {
		cn, role string
		loginAge time.Duration
	}{
		{"admin.manager.ca.admin." + domain, "admin", 0},
		{"admin.manager.ca.admin." + domain, "admin", time.Minute},
		{"viewer.manager.ca.admin." + domain, "viewer", 0},
		{"monitor.manager.ca.admin." + domain, "monitor", 0},
		{"node1.workload.dp.system." + domain, "workload", 0},
		{"node1.workload.dp.system." + domain, "admin", 0},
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
			if err := authorizeExec(ctx, gd, action, nil); err == nil {
				t.Errorf("%s as %s, %s after login, may %s", c.cn, c.role, c.loginAge, action)
			}
		}
	}
}

// shellAllowedForAdmin is the predefined policies and one that lets the admin role open a
// shell, for the tests of what happens once the gate has let a caller through.
func shellAllowedForAdmin() map[string]map[string]*access.PolicyList {
	m := maps.Clone(predefined.PolicyMap)
	list := &access.PolicyList{Allow: []access.Policy{
		policy.MustParsePolicy("AdminRole", "$user.roles list_contains `admin`"),
	}}
	m["remote_shell"] = map[string]*access.PolicyList{"cplane_execute_command": list, "dp_execute_command": list}
	return m
}

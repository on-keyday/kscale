package sourceblock_test

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/on-keyday/kscale/access"
	"github.com/on-keyday/kscale/access/audit"
	"github.com/on-keyday/kscale/access/predefined"
	"github.com/on-keyday/kscale/peer"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/service"
	"github.com/on-keyday/kscale/service/sourceblock"
)

// A popcache node's identity may do nothing on source_block (its verdicts are read
// from it); a monitor may read; an administrator may do all.
func TestSourceBlockPolicy(t *testing.T) {
	const domain = "kscale.local"
	root := access.NewRootAuthority(domain)
	gate := &service.SourceBlockGated{
		Inner:      &sourceblock.Service{Handlers: sourceblock.New()},
		Controller: access.NewAccessController(predefined.PolicyMap),
		Resource:   predefined.ResourceMap()[predefined.ResourceSourceBlock],
		Root:       root,
		Audit:      audit.NewLoggerAudit(io.Discard),
	}
	for _, tc := range []struct {
		cn, role    string
		read, write bool
	}{
		{"node1.popcache.dp.system." + domain, "popcache", false, false},
		{"monitor.manager.ca.admin." + domain, "monitor", true, false},
		{"admin.manager.ca.admin." + domain, "admin", true, true},
	} {
		fn, err := access.ParseCommonNameToFullNameStrict(tc.cn, domain)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := root.CreateLeafDescendant(fn, true)
		if err != nil {
			t.Fatal(err)
		}
		user := access.NewUserContext(leaf, []access.Attribute{
			access.NewAttribute("application", tc.role),
			access.NewAttribute("roles", []string{tc.role}),
		})
		ctx := peer.WithPeer(context.Background(), peer.NewPeer(nil, access.NewContextCollector().CollectUser(user)))
		check := func(action string, allowed bool, err error) {
			t.Helper()
			if allowed && err != nil {
				t.Errorf("%s %s: %v", tc.role, action, err)
			}
			if !allowed && (err == nil || !strings.Contains(err.Error(), "permission denied")) {
				t.Errorf("%s %s: %v, want permission denied", tc.role, action, err)
			}
		}
		if tc.role == "popcache" {
			// The identity is a real node's: the one thing policy allows it passes.
			dl := peer.GetPeer(ctx).Policy().
				CollectResource(predefined.ResourceMap()["dp_operations"]).
				CollectEnvironment(access.NewEnvironment([]access.Attribute{
					access.NewAuthorityAttributeMapper(root),
					access.NewAttributeManager("args", []access.Attribute{access.NewAttribute("file_name", "m.wasm")}),
				})).
				CollectAction(access.NewAction("download_file", nil)).
				Build(ctx, gate.Audit)
			if err := gate.Controller.CanAccess(dl); err != nil {
				t.Fatalf("not a popcache node's identity: %v", err)
			}
		}
		_, err = gate.Apply(ctx, &pbaccess.ResourceSourceBlockActionApplyArgsDTO{Prefix: "203.0.113.7", ExpiresAt: "1h", Reason: "x"})
		check("apply", tc.write, err)
		_, err = gate.Delete(ctx, &pbaccess.ResourceSourceBlockActionDeleteArgsDTO{Prefix: "203.0.113.7"})
		check("delete", tc.write, err)
		_, err = gate.List(ctx, &pbaccess.ResourceSourceBlockActionListArgsDTO{})
		check("list", tc.read, err)
		_, err = gate.Verdicts(ctx, &pbaccess.ResourceSourceBlockActionVerdictsArgsDTO{})
		check("verdicts", tc.read, err)
	}
}

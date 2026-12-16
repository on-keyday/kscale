package userhierarchyauthority_test

import (
	"context"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/on-keyday/kscale/access"
	"github.com/on-keyday/kscale/access/audit"
	"github.com/on-keyday/kscale/access/predefined"
	"github.com/on-keyday/kscale/peer"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/service"
	"github.com/on-keyday/kscale/service/userhierarchyauthority"
)

// gateAsAdmin returns the generated user_hierarchy_authority gate over the
// handlers of a CA whose domain (and root authority name) is domain, and a
// context carrying an admin under admin.ca.manager, as the control plane builds it.
func gateAsAdmin(t *testing.T, domain string) (*service.UserHierarchyAuthorityGated, access.RootAuthority, context.Context) {
	t.Helper()
	root := access.NewRootAuthority(domain)
	fn, err := access.ParseCommonNameToFullNameStrict("admin.manager.ca.admin."+domain, domain)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := root.CreateLeafDescendant(fn, true)
	if err != nil {
		t.Fatal(err)
	}
	user := access.NewUserContext(leaf, []access.Attribute{
		access.NewAttribute("application", "admin"),
		access.NewAttribute("roles", []string{"admin"}),
	})
	p := peer.NewPeer(nil, access.NewContextCollector().CollectUser(user))
	g := &service.UserHierarchyAuthorityGated{
		Inner:      &userhierarchyauthority.Handlers{Root: root, Domain: domain},
		Controller: access.NewAccessController(predefined.PolicyMap),
		Resource:   predefined.ResourceMap()[predefined.ResourceUserHierarchyAuthority],
		Root:       root,
		Audit:      audit.NewLoggerAudit(io.Discard),
	}
	return g, root, peer.WithPeer(context.Background(), p)
}

// leaves is every leaf's tree path below the root.
func leaves(a access.Authority, out map[string][]string) {
	if a.IsLeaf() {
		names := a.FullName().Names[1:]
		out[strings.Join(names, "/")] = names
		return
	}
	for _, c := range a.Children() {
		leaves(c, out)
	}
}

// The subtrees create_authority lets an admin create in, by the name suffix it
// matches.
var allowedSubtrees = [][]string{{"admin", "ca"}, {"admin", "dp"}, {"system", "dp"}, {"system", "metrics"}}

// Whatever authority_name the gate lets through, the handler creates the
// authority inside a subtree the policy allows: the policy judged the name the
// handler acts on. The CA domain is a flag; a domain whose last labels are
// those of an allowed suffix ("admin", "system") used to be trimmed off a name
// the policy had already judged, putting "x.ca.admin" at the top-level "ca/x".
func TestCreatedAuthorityIsWhereThePolicyJudged(t *testing.T) {
	names := []string{
		"n1.ca.admin", "N1.CA.Admin", "n1.dp.system", "n1.metrics.system", "a..ca.admin",
		"n1.dp.system.kscale.local", "n1.ca.admin.admin", "n1.dp.system.system", "n1.ca.admin.ca.admin",
		"n1.admin", "n1.system", "evil.admin.kscale.local",
	}
	for _, domain := range []string{"kscale.local", "admin", "system", "ca.admin", "dp.system"} {
		for _, name := range names {
			for _, verb := range []string{"create", "apply"} {
				g, root, ctx := gateAsAdmin(t, domain)
				before := map[string][]string{}
				leaves(root, before)
				var err error
				if verb == "create" {
					_, err = g.Create(ctx, &pbaccess.ResourceUserHierarchyAuthorityActionCreateArgsDTO{AuthorityName: name})
				} else {
					_, err = g.Apply(ctx, &pbaccess.ResourceUserHierarchyAuthorityActionApplyArgsDTO{AuthorityName: name})
				}
				after := map[string][]string{}
				leaves(root, after)
				for k, path := range after {
					if _, ok := before[k]; ok {
						continue
					}
					if err != nil {
						t.Errorf("domain %q %s %q: refused (%v) yet created %s", domain, verb, name, err, k)
					}
					if !slices.ContainsFunc(allowedSubtrees, func(s []string) bool { return len(path) > len(s) && slices.Equal(path[:len(s)], s) }) {
						t.Errorf("domain %q %s %q: created %s, outside every subtree create_authority allows", domain, verb, name, k)
					}
				}
			}
		}
	}
}

// A name spelled in upper case is judged as the lower-case path the handler
// creates, so it is neither refused for its case nor let past a suffix check
// the lower-case form would fail.
func TestAuthorityNameCaseIsJudgedAsCreated(t *testing.T) {
	g, root, ctx := gateAsAdmin(t, "kscale.local")
	resp, err := g.Create(ctx, &pbaccess.ResourceUserHierarchyAuthorityActionCreateArgsDTO{AuthorityName: "N1.DP.System"})
	if err != nil {
		t.Fatalf("create N1.DP.System: %v", err)
	}
	if resp.AuthorityName != "n1.dp.system" {
		t.Errorf("create echoed %q, want the created n1.dp.system", resp.AuthorityName)
	}
	if _, ok := root.GetDescendant(access.NewFullName([]string{"system", "dp", "n1"})); !ok {
		t.Error("system/dp/n1 not created")
	}
	if _, err := g.Create(ctx, &pbaccess.ResourceUserHierarchyAuthorityActionCreateArgsDTO{AuthorityName: "N2.ROUTER.SYSTEM"}); err == nil {
		t.Error("create N2.ROUTER.SYSTEM allowed")
	}
}

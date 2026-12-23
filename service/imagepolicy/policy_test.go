package imagepolicy_test

import (
	"bytes"
	"context"
	"testing"

	"github.com/on-keyday/kscale/access"
	"github.com/on-keyday/kscale/access/audit"
	"github.com/on-keyday/kscale/access/predefined"
	"github.com/on-keyday/kscale/peer"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/service"
	"github.com/on-keyday/kscale/service/imagepolicy"
)

const domain = "kscale.local"

// gateAs returns the generated image_policy gate over store, a context
// carrying a caller with role (built the way the control plane builds one), and
// the audit log it writes to.
func gateAs(t *testing.T, store *imagepolicy.Service, role string) (*service.ImagePolicyGated, context.Context, *bytes.Buffer) {
	t.Helper()
	root := access.NewRootAuthority(domain)
	fn, err := access.ParseCommonNameToFullNameStrict(role+".manager.ca.admin."+domain, domain)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := root.CreateLeafDescendant(fn, true)
	if err != nil {
		t.Fatal(err)
	}
	user := access.NewUserContext(leaf, []access.Attribute{
		access.NewAttribute("application", role),
		access.NewAttribute("roles", []string{role}),
	})
	p := peer.NewPeer(nil, access.NewContextCollector().CollectUser(user))
	log := &bytes.Buffer{}
	g := &service.ImagePolicyGated{
		Inner:      store,
		Controller: access.NewAccessController(predefined.PolicyMap),
		Resource:   predefined.ResourceMap()[predefined.ResourceImagePolicy],
		Root:       root,
		Audit:      audit.NewLoggerAudit(log),
	}
	return g, peer.WithPeer(context.Background(), p), log
}

// admin writes; monitor only reads.
func TestPolicy(t *testing.T) {
	store := &imagepolicy.Service{Handlers: imagepolicy.New()}
	args := &pbaccess.ResourceImagePolicyActionApplyArgsDTO{Name: "p", Allow: []string{"registry.example/*"}}
	admin, actx, _ := gateAs(t, store, "admin")
	mon, mctx, _ := gateAs(t, store, "monitor")
	if _, err := mon.Apply(mctx, args); err == nil {
		t.Error("monitor apply allowed")
	}
	if _, err := admin.Apply(actx, args); err != nil {
		t.Fatalf("admin apply: %v", err)
	}
	if got, err := mon.List(mctx, &pbaccess.ResourceImagePolicyActionListArgsDTO{}); err != nil || len(got.Items) != 1 {
		t.Errorf("monitor list: %v, %v", got, err)
	}
	if _, err := mon.Get(mctx, &pbaccess.ResourceImagePolicyActionGetArgsDTO{Name: "p"}); err != nil {
		t.Errorf("monitor get: %v", err)
	}
	if _, err := mon.Delete(mctx, &pbaccess.ResourceImagePolicyActionDeleteArgsDTO{Name: "p"}); err == nil {
		t.Error("monitor delete allowed")
	}
	if store.Check("someone/app") == nil {
		t.Error("the policy went away")
	}
	if _, err := admin.Delete(actx, &pbaccess.ResourceImagePolicyActionDeleteArgsDTO{Name: "p"}); err != nil {
		t.Errorf("admin delete: %v", err)
	}
}

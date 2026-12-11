package workloadsecret_test

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/on-keyday/kscale/access"
	"github.com/on-keyday/kscale/access/audit"
	"github.com/on-keyday/kscale/access/predefined"
	"github.com/on-keyday/kscale/peer"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/service"
	"github.com/on-keyday/kscale/service/workloadsecret"
)

const domain = "kscale.local"

// gateAs returns the generated workload_secret gate over store, a context
// carrying a caller with role (built the way the control plane builds one), and
// the audit log it writes to.
func gateAs(t *testing.T, store *workloadsecret.Store, role string) (*service.WorkloadSecretGated, context.Context, *bytes.Buffer) {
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
	g := &service.WorkloadSecretGated{
		Inner:      store,
		Controller: access.NewAccessController(predefined.PolicyMap),
		Resource:   predefined.ResourceMap()[predefined.ResourceWorkloadSecret],
		Root:       root,
		Audit:      audit.NewLoggerAudit(log),
	}
	return g, peer.WithPeer(context.Background(), p), log
}

// admin sets and deletes; monitor only lists and gets; the audit log does not
// carry the value (the answers are checked in TestValueIsWriteOnly).
func TestPolicyAndAudit(t *testing.T) {
	const value = "correct-horse-battery"
	store := workloadsecret.New()
	admin, actx, alog := gateAs(t, store, "admin")
	if _, err := admin.Apply(actx, &pbaccess.ResourceWorkloadSecretActionApplyArgsDTO{Name: "api", Value: value}); err != nil {
		t.Fatalf("admin apply: %v", err)
	}
	if alog.Len() == 0 {
		t.Fatal("apply was not audited")
	}
	if strings.Contains(alog.String(), value) {
		t.Fatalf("audit log holds the value: %s", alog)
	}

	mon, mctx, _ := gateAs(t, store, "monitor")
	if _, err := mon.List(mctx, &pbaccess.ResourceWorkloadSecretActionListArgsDTO{}); err != nil {
		t.Errorf("monitor list denied: %v", err)
	}
	if _, err := mon.Get(mctx, &pbaccess.ResourceWorkloadSecretActionGetArgsDTO{Name: "api"}); err != nil {
		t.Errorf("monitor get denied: %v", err)
	}
	if _, err := mon.Apply(mctx, &pbaccess.ResourceWorkloadSecretActionApplyArgsDTO{Name: "api", Value: "x"}); err == nil {
		t.Error("monitor apply allowed")
	}
	if _, err := mon.Delete(mctx, &pbaccess.ResourceWorkloadSecretActionDeleteArgsDTO{Name: "api"}); err == nil {
		t.Error("monitor delete allowed")
	}
	if v, _, ok := store.Lookup("api"); !ok || v != value {
		t.Fatalf("secret changed by the monitor's attempts: %q %v", v, ok)
	}
	if _, err := admin.Delete(actx, &pbaccess.ResourceWorkloadSecretActionDeleteArgsDTO{Name: "api"}); err != nil {
		t.Errorf("admin delete: %v", err)
	}
}

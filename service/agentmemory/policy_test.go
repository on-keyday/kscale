package agentmemory_test

import (
	"context"
	"io"
	"testing"

	"github.com/on-keyday/kscale/access"
	"github.com/on-keyday/kscale/access/audit"
	"github.com/on-keyday/kscale/access/predefined"
	"github.com/on-keyday/kscale/peer"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
	"github.com/on-keyday/kscale/service"
	"github.com/on-keyday/kscale/service/agentmemory"
)

const domain = "kscale.local"

// gateAs returns the generated agent_memory gate over a fresh store, and a context
// carrying a caller with the given role, built the way the control plane builds it
// (leaf authority under admin.ca.manager, roles=[role]).
func gateAs(t *testing.T, store *agentmemory.Handlers, role string) (*service.AgentMemoryGated, context.Context) {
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
	g := &service.AgentMemoryGated{
		Inner:      store,
		Controller: access.NewAccessController(predefined.PolicyMap),
		Resource:   predefined.ResourceMap()[predefined.ResourceAgentMemory],
		Root:       root,
		Audit:      audit.NewLoggerAudit(io.Discard),
	}
	return g, peer.WithPeer(context.Background(), p)
}

func apply(g *service.AgentMemoryGated, ctx context.Context, name string) error {
	_, err := g.Apply(ctx, &pbaccess.ResourceAgentMemoryActionApplyArgsDTO{Name: name, Text: "note"})
	return err
}

func del(g *service.AgentMemoryGated, ctx context.Context, name string) error {
	_, err := g.Delete(ctx, &pbaccess.ResourceAgentMemoryActionDeleteArgsDTO{Name: name})
	return err
}

// The monitoring agents write and delete agent/ entries only: an agent misled by
// what it read can neither forge an operator note nor erase or overwrite one.
func TestMonitorWritesAgentNamespaceOnly(t *testing.T) {
	store := agentmemory.New()
	admin, actx := gateAs(t, store, "admin")
	if err := apply(admin, actx, "op/dns-syncobjects"); err != nil {
		t.Fatalf("admin op/ apply: %v", err)
	}

	mon, mctx := gateAs(t, store, "monitor")
	if err := apply(mon, mctx, "agent/s2-renewal"); err != nil {
		t.Errorf("monitor agent/ apply denied: %v", err)
	}
	for _, name := range []string{"op/dns-syncobjects", "op/new", "plain"} {
		if err := apply(mon, mctx, name); err == nil {
			t.Errorf("monitor apply %q allowed", name)
		}
	}
	if err := del(mon, mctx, "op/dns-syncobjects"); err == nil {
		t.Error("monitor delete of an op/ entry allowed")
	}
	if err := del(mon, mctx, "agent/s2-renewal"); err != nil {
		t.Errorf("monitor agent/ delete denied: %v", err)
	}
	if _, err := mon.List(mctx, &pbaccess.ResourceAgentMemoryActionListArgsDTO{}); err != nil {
		t.Errorf("monitor list denied: %v", err)
	}
	got, err := admin.Get(actx, &pbaccess.ResourceAgentMemoryActionGetArgsDTO{Name: "op/dns-syncobjects"})
	if err != nil || got.Text != "note" {
		t.Errorf("op/ entry not intact after the monitor's attempts: %+v, %v", got, err)
	}
}

// Every entry is namespaced: the namespace is its provenance, so the operator
// cannot write one without it either.
func TestEntriesNeedANamespace(t *testing.T) {
	admin, actx := gateAs(t, agentmemory.New(), "admin")
	if err := apply(admin, actx, "plain"); err == nil {
		t.Error("admin apply without op/ or agent/ allowed")
	}
	for _, name := range []string{"op/x", "agent/x"} {
		if err := apply(admin, actx, name); err != nil {
			t.Errorf("admin apply %q denied: %v", name, err)
		}
	}
	if err := del(admin, actx, "agent/x"); err != nil {
		t.Errorf("admin delete denied: %v", err)
	}
}

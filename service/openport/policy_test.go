package openport

import (
	"context"
	"reflect"
	"testing"

	"github.com/on-keyday/kscale/access"
	"github.com/on-keyday/kscale/access/audit"
	"github.com/on-keyday/kscale/access/predefined"
)

// The gate shows policies the canonical "proto:port" of every entry, with any
// "@<ip>" source dropped, so an exact-match deny list ("tcp:22") still matches.
func TestPolicyPorts(t *testing.T) {
	got, err := PolicyPorts([]string{"tcp:22@203.0.113.5", "icmp:echo@203.0.113.5", "udp:53", "tcp:8539"})
	if err != nil {
		t.Fatalf("PolicyPorts: %v", err)
	}
	want := []string{"tcp:22", "icmp:echo", "udp:53", "tcp:8539"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("PolicyPorts = %v, want %v", got, want)
	}
	// Not canonical: a leading zero reached the router as "eq 22" while the deny
	// list never saw "tcp:22". Refused rather than rewritten, so the stored desired
	// state is exactly what the policy judged.
	for _, bad := range []string{"tcp:022", "tcp:0", "udp:+53", "tcp:22@203.0.113.005"} {
		if _, err := PolicyPorts([]string{bad}); err == nil {
			t.Errorf("PolicyPorts(%q) succeeded, want error", bad)
		}
	}
}

// The predefined deny policies, fed what the gate feeds them, refuse a control or
// SSH port however it is spelled, and let an ordinary source-limited port through.
func TestDenyPoliciesSeePolicyPorts(t *testing.T) {
	var tmpl access.ResourceTemplate
	for _, r := range predefined.Resources() {
		if r.Name() == "open_port" {
			tmpl = r
		}
	}
	if tmpl == nil {
		t.Fatal("no open_port resource template")
	}
	denied := func(raw []string) bool {
		ports, err := PolicyPorts(raw)
		if err != nil {
			t.Fatalf("PolicyPorts(%v): %v", raw, err)
		}
		ctx := &access.PolicyContext{
			Context:     context.Background(),
			Resource:    tmpl.CreateInstance("open_port", nil),
			Action:      access.NewAction("apply", nil),
			Audit:       nopAudit{},
			Environment: access.NewEnvironment([]access.Attribute{access.NewAttributeManager("args", []access.Attribute{access.NewAttribute("ports", ports)})}),
		}
		for _, p := range predefined.DenyPolicies() {
			if d := p.Satisfy(ctx); d.Err == nil && d.Result {
				return true
			}
		}
		return false
	}
	for _, raw := range [][]string{{"tcp:22@203.0.113.5"}, {"tcp:443", "tcp:9444@203.0.113.5"}, {"udp:9443"}} {
		if !denied(raw) {
			t.Errorf("%v not denied", raw)
		}
	}
	for _, raw := range [][]string{{"tcp:8539@203.0.113.5"}, {"tcp:8889", "icmp:echo"}} {
		if denied(raw) {
			t.Errorf("%v denied", raw)
		}
	}
}

type nopAudit struct{}

func (nopAudit) RecordPolicyStart(audit.AuditDecisionType, *audit.PolicyStartRecord) {}
func (nopAudit) RecordPolicyDecision(audit.AuditDecisionType, audit.Decision)        {}
func (nopAudit) RecordAttributeResolve(*audit.ResolveRecord)                         {}
func (nopAudit) RecordUsedValue(*audit.UsedValueRecord)                              {}
func (nopAudit) RecordCompareResult(*audit.CompareResultRecord)                      {}

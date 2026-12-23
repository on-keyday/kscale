package dataplanenode

import (
	"context"
	"log/slog"
	"slices"
	"testing"

	"github.com/on-keyday/kscale/dpbroker"
	pbaccess "github.com/on-keyday/kscale/protobuf/proto/access"
)

// TestDrain: drain by short name reaches every agent of the machine, connected or
// only declared; list, get and watch show the state and what remains; undrain
// clears both.
func TestDrain(t *testing.T) {
	const (
		lb    = "s1.l4lb.dp.system.kscale.local"
		work  = "s1.workload.dp.system.kscale.local"
		other = "s2.workload.dp.system.kscale.local"
	)
	b := dpbroker.New()
	b.Add("l4lb", connectedPeer(t, lb))
	state := map[string]string{}
	h := &Handlers{
		Broker: b, Logger: slog.Default(),
		ExpectedNodes: func() map[string]string {
			return map[string]string{lb: "l4lb", work: "workload", other: "workload"}
		},
		DrainedAt: func(cn string) string { return state[cn] },
		DrainRemaining: func(cn, dpType string) []string {
			if dpType == "l4lb" {
				return []string{"still announces"}
			}
			return nil
		},
		SetDrained: func(nodes map[string]string, at string) {
			for cn := range nodes {
				state[cn] = at
			}
		},
	}
	ctx := context.Background()
	resp, err := h.Drain(ctx, &pbaccess.ResourceDataplaneNodeActionDrainArgsDTO{CommonName: "s1"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(resp.Nodes, []string{lb, work}) || !slices.Equal(resp.Remaining, []string{lb + ": still announces"}) {
		t.Fatalf("drain = %+v", resp)
	}
	rows := func() map[string]*pbaccess.ResourceDataplaneNodeActionGetResponseDTO {
		l, err := h.List(ctx, &pbaccess.ResourceDataplaneNodeActionListArgsDTO{})
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]*pbaccess.ResourceDataplaneNodeActionGetResponseDTO{}
		for _, it := range l.Items {
			m[it.CommonName] = it
		}
		return m
	}
	got := rows()
	if got[lb].DrainedAt == "" || len(got[lb].DrainRemaining) != 1 || got[work].DrainedAt == "" || len(got[work].DrainRemaining) != 0 || got[other].DrainedAt != "" {
		t.Fatalf("list = %+v", got)
	}
	g, err := h.Get(ctx, &pbaccess.ResourceDataplaneNodeActionGetArgsDTO{CommonName: lb})
	if err != nil || g.DrainedAt == "" {
		t.Fatalf("get = %+v, %v", g, err)
	}
	if w := watchRow(g); w.DrainedAt != g.DrainedAt || !slices.Equal(w.DrainRemaining, g.DrainRemaining) {
		t.Fatalf("watch row = %+v", w)
	}
	if u, err := h.Undrain(ctx, &pbaccess.ResourceDataplaneNodeActionUndrainArgsDTO{CommonName: "s1"}); err != nil || len(u.Nodes) != 2 {
		t.Fatalf("undrain = %+v, %v", u, err)
	}
	if got := rows(); got[lb].DrainedAt != "" || len(got[lb].DrainRemaining) != 0 {
		t.Fatalf("after undrain: %+v", got[lb])
	}
	if _, err := h.Drain(ctx, &pbaccess.ResourceDataplaneNodeActionDrainArgsDTO{CommonName: "nosuch"}); err == nil {
		t.Fatal("a selector that matches nothing must be an error")
	}
	if _, err := (&Handlers{Broker: b}).Drain(ctx, &pbaccess.ResourceDataplaneNodeActionDrainArgsDTO{CommonName: "s1"}); err == nil {
		t.Fatal("without a store drain must be refused")
	}
}

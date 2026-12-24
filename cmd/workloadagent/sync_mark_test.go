package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"testing"

	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
	"github.com/on-keyday/kscale/workload"
	"github.com/on-keyday/kscale/workload/netdp"
)

// failingDatapath is a gateDatapath whose SetEndpoints reports err.
type failingDatapath struct {
	gateDatapath
	err error
}

func (d *failingDatapath) SetEndpoints(eps []workload.Endpoint) error {
	return errors.Join(d.gateDatapath.SetEndpoints(eps), d.err)
}

// An agent that restarts without the control plane keeps what the datapath holds between
// nodes, also if a pod of the set never got all it declares. It keeps nothing if the
// datapath may still have held what an earlier set allowed.
func TestSyncErrorAndTheNextAgent(t *testing.T) {
	for _, c := range []struct {
		name string
		err  error
		keep bool
	}{
		{"no error", nil, true},
		{"a pod did not get what it declares", errors.New("web: local_ports not let through"), true},
		{"an earlier allow may be left", fmt.Errorf("sync: %w", errors.Join(errors.New("web: no veth"), netdp.ErrNotWithdrawn)), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx, logger := context.Background(), slog.New(slog.DiscardHandler)
			record := workload.WithRecord(filepath.Join(t.TempDir(), recordFile))
			rt := &gateRuntime{pods: map[string]*criapi.PodSandbox{}, ctrs: map[string]*criapi.Container{}}

			dp := &failingDatapath{err: c.err}
			engine := newEngine(rt, dp, nil, record)
			if err := engine.Apply(ctx, []workload.Spec{{Name: "web", Image: "a:1", Network: workload.NetworkPod}}); err != nil {
				t.Fatal(err)
			}
			(&endpointSync{engine: engine, dp: dp, logger: logger}).run(ctx)
			engine.Close()

			next := &failingDatapath{err: c.err}
			engine = newEngine(rt, next, nil, record)
			defer engine.Close()
			if ok, err := engine.Restore(ctx, 0); !ok || err != nil {
				t.Fatalf("Restore = %v, %v", ok, err)
			}
			(&endpointSync{engine: engine, dp: next, logger: logger}).run(ctx)
			if kept := next.dropped == 0; kept != c.keep {
				t.Errorf("kept what is between nodes: %v, want %v", kept, c.keep)
			}
		})
	}
}

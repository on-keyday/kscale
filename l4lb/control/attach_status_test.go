package control

import (
	"context"
	"testing"

	"github.com/on-keyday/kscale/consts"
	"github.com/on-keyday/kscale/l4lb/l4lbdrv"
)

// detachedDriver is a driver whose program came off the interface.
type detachedDriver struct {
	StubDriver
	problem string
}

func (d *detachedDriver) AttachProblem() string { return d.problem }

// TestLocalStatusDegraded: what is wrong with the XDP attachment is in the local status
// while it lasts; the dataplane counts as running.
func TestLocalStatusDegraded(t *testing.T) {
	d := &detachedDriver{StubDriver: StubDriver{logger: quietLogger()}, problem: "the balancer XDP program is not attached"}
	c := New(&l4lbdrv.FixedConfig{}, func(*l4lbdrv.FixedConfig, *l4lbdrv.DynamicConfig, Driver) (Driver, error) { return d, nil }, quietLogger())
	if st := c.LocalStatus(); st.Degraded != "" {
		t.Fatalf("before the start: %+v", st)
	}
	must(t, c.Start(context.Background()))
	if st := c.LocalStatus(); st.Degraded != d.problem || st.AppStatus != consts.AppStatusRunning.String() {
		t.Fatalf("status = %+v", st)
	}
	d.problem = ""
	if st := c.LocalStatus(); st.Degraded != "" {
		t.Fatalf("after it was put back: %+v", st)
	}
}

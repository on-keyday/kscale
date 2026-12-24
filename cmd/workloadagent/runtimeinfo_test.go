package main

import (
	"context"
	"errors"
	"log/slog"
	"testing"

	"github.com/on-keyday/kscale/protobuf/proto/containerd"
	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
	"github.com/on-keyday/kscale/stat"
	"github.com/on-keyday/kscale/workload"
	"github.com/on-keyday/kscale/workload/netdp"
)

type infoRuntime struct{ err error }

func (r *infoRuntime) Version(context.Context, *criapi.VersionRequest) (*criapi.VersionResponse, error) {
	return &criapi.VersionResponse{RuntimeName: "containerd", RuntimeVersion: "v2.1.0"}, r.err
}

func (r *infoRuntime) Status(context.Context, *criapi.StatusRequest) (*criapi.StatusResponse, error) {
	return &criapi.StatusResponse{}, r.err
}

func (r *infoRuntime) PluginInfo(context.Context, *containerd.PluginInfoRequest) (*containerd.PluginInfoResponse, error) {
	return nil, errors.New("not asked for")
}

// What the runtime answered is in the node's stats, beside the app status.
func TestStatsHaveContainerRuntime(t *testing.T) {
	rt := &infoRuntime{}
	info := workload.NewRuntimeInfo(rt, nil)
	dp := netdp.New(slog.New(slog.DiscardHandler))
	defer dp.Close()
	h := &workloadHooks{logger: slog.New(slog.DiscardHandler), promMetrics: &stat.PromMetrics{}, lc: stat.NewAppLifecycle(), dp: dp, runtimeInfo: info}
	get := func() (got *pbstat.ContainerRuntimeStat) {
		app := false
		for _, st := range h.Stats() {
			app = app || st.CdnAppRealtime != nil
			if st.ContainerRuntime != nil {
				got = st.ContainerRuntime
			}
		}
		if !app {
			t.Error("the app status is gone")
		}
		return got
	}
	if st := get(); st != nil {
		t.Fatalf("before the first answer: %+v", st)
	}
	info.Sample(context.Background())
	if st := get(); st == nil || st.RuntimeName != "containerd" || st.RuntimeVersion != "v2.1.0" {
		t.Fatalf("got %+v", st)
	}
	rt.err = errors.New("refused")
	info.Sample(context.Background())
	if st := get(); st == nil || st.RuntimeVersion != "" || st.RuntimeError != "version: refused" {
		t.Fatalf("the runtime does not answer: %+v", st)
	}
}

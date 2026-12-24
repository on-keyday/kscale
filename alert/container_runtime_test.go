package alert

import (
	"strings"
	"testing"
	"time"

	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
)

func TestContainerRuntime(t *testing.T) {
	const network, runtime = "NetworkReady: NetworkPluginNotReady: no config", "RuntimeReady: not reported"
	for _, c := range []struct {
		name       string
		st         *pbstat.ContainerRuntimeStat
		needsPods  bool
		want, less string // in the message; not in it
	}{
		{"ready", &pbstat.ContainerRuntimeStat{RuntimeName: "containerd"}, true, "", ""},
		{"an older agent, or not a workload node", nil, true, "", ""},
		{"no answer", &pbstat.ContainerRuntimeStat{RuntimeError: "version: refused"}, false, "does not answer: version: refused", ""},
		{"no network", &pbstat.ContainerRuntimeStat{RuntimeNotReady: []string{network}}, true, "not ready: " + network, ""},
		{"no network, not needed", &pbstat.ContainerRuntimeStat{RuntimeNotReady: []string{network}}, false, "", ""},
		{"neither, network not needed", &pbstat.ContainerRuntimeStat{RuntimeNotReady: []string{runtime, network}}, false, runtime, "NetworkReady"},
		{"OCI runtime unknown", &pbstat.ContainerRuntimeStat{OciRuntimes: []*pbstat.OciRuntimeStat{{OciError: "?"}}}, true, "", ""},
	} {
		e := resourceEnv(t, "n")
		e.NeedsPodNetwork = func(string) bool { return c.needsPods }
		e.Stat.Set("n", &pbstat.StatBatch{Stats: []*pbstat.Stats{{CommonName: "n"}, {ContainerRuntime: c.st}}})
		got := e.evaluate(time.Now())
		a, ok := got[key(KindContainerRuntime, "n")]
		if ok != (c.want != "") || !strings.Contains(a.Message, c.want) || ok && a.Severity != SevWarning ||
			c.less != "" && strings.Contains(a.Message, c.less) || len(got) > 1 {
			t.Errorf("%s: %+v", c.name, got)
		}
	}
}

// Old stats neither start nor end the alert.
func TestContainerRuntimeStale(t *testing.T) {
	e := resourceEnv(t, "n")
	e.Stat.Set("n", &pbstat.StatBatch{Stats: []*pbstat.Stats{{ContainerRuntime: &pbstat.ContainerRuntimeStat{RuntimeError: "x"}}}})
	k, late := key(KindContainerRuntime, "n"), time.Now().Add(time.Hour)
	if _, ok := e.evaluate(late)[k]; ok {
		t.Error("started by old stats")
	}
	e.tick(time.Now())
	if _, ok := e.evaluate(late)[k]; !ok {
		t.Error("ended by old stats")
	}
}

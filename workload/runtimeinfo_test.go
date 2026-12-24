package workload

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/on-keyday/kscale/cri"
	"github.com/on-keyday/kscale/protobuf/proto/containerd"
	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
)

// infoFake answers as containerd 2 does.
type infoFake struct {
	version               string
	versionErr, statusErr error
	pluginErr             error
	pluginTakes           time.Duration
	conditions            []*criapi.RuntimeCondition
	config                string
	features              map[string]string // what `<binary> features` prints, by binary ("" = the default)
	asked                 []string          // "<shim> <binary>" of each PluginInfo
}

func (f *infoFake) Version(context.Context, *criapi.VersionRequest) (*criapi.VersionResponse, error) {
	if f.versionErr != nil {
		return nil, f.versionErr
	}
	return &criapi.VersionResponse{RuntimeName: "containerd", RuntimeVersion: f.version}, nil
}

func (f *infoFake) Status(_ context.Context, r *criapi.StatusRequest) (*criapi.StatusResponse, error) {
	if f.statusErr != nil {
		return nil, f.statusErr
	}
	resp := &criapi.StatusResponse{Status: &criapi.RuntimeStatus{Conditions: f.conditions}}
	if r.Verbose {
		resp.Info = map[string]string{"config": f.config}
	}
	return resp, nil
}

func (f *infoFake) PluginInfo(_ context.Context, r *containerd.PluginInfoRequest) (*containerd.PluginInfoResponse, error) {
	var req containerd.RuntimeRequest
	var opts containerd.RuncOptions
	if r.Type != "io.containerd.runtime.v2" || r.Id != "task" || r.Options.TypeUrl != "containerd.types.RuntimeRequest" {
		return nil, errors.New("not the request for a runtime's info")
	}
	if err := req.Decode(r.Options.Value); err != nil {
		return nil, err
	}
	if req.Options != nil {
		if req.Options.TypeUrl != "containerd.runc.v1.Options" {
			return nil, errors.New("unknown options")
		}
		if err := opts.Decode(req.Options.Value); err != nil {
			return nil, err
		}
	}
	f.asked = append(f.asked, req.RuntimePath+" "+opts.BinaryName)
	time.Sleep(f.pluginTakes) // as the client, whatever ctx says
	if f.pluginErr != nil {
		return nil, f.pluginErr
	}
	info := &containerd.RuntimeInfo{Name: "io.containerd.runc.v2"}
	if s, ok := f.features[opts.BinaryName]; ok {
		info.Features = &containerd.Any{TypeUrl: "types.containerd.io/opencontainers/runtime-spec/1/features/Features", Value: []byte(s)}
	}
	b, err := info.Append(nil)
	return &containerd.PluginInfoResponse{Extra: &containerd.Any{TypeUrl: "containerd.types.RuntimeInfo", Value: b}}, err
}

func condition(typ string, ok bool) *criapi.RuntimeCondition {
	c := &criapi.RuntimeCondition{Type: typ, Status: ok}
	if !ok {
		c.Reason, c.Message = "NotGood", "because\nof it"
	}
	return c
}

func newInfoFake() *infoFake {
	return &infoFake{
		version:    "2.1.0",
		conditions: []*criapi.RuntimeCondition{condition("RuntimeReady", true), condition("NetworkReady", true), condition("ContainerdHasNoDeprecationWarnings", false)},
		config:     `{"containerd":{"defaultRuntimeName":"runc","runtimes":{"runc":{"runtimeType":"io.containerd.runc.v2","runtimePath":"","options":{"SystemdCgroup":true}}}},"registry":{"configs":{"r":{"auth":{"password":"hunter2"}}}}}`,
		features:   map[string]string{"": `{"ociVersionMin":"1.0.0","annotations":{"org.opencontainers.runc.version":"1.3.3"}}`},
	}
}

func infoOf(f *infoFake) (*RuntimeInfo, *bytes.Buffer) {
	var log bytes.Buffer
	return NewRuntimeInfo(f, slog.New(slog.NewTextHandler(&log, nil))), &log
}

func TestRuntimeInfo(t *testing.T) {
	r, log := infoOf(newInfoFake())
	if r.Stat() != nil {
		t.Fatal("a stat before the first answer")
	}
	r.Sample(context.Background())
	st := r.Stat()
	if st.RuntimeName != "containerd" || st.RuntimeVersion != "2.1.0" || st.RuntimeError != "" || len(st.RuntimeNotReady) != 0 {
		t.Fatalf("got %+v", st)
	}
	if len(st.OciRuntimes) != 1 || st.OciRuntimes[0].OciHandler != "runc" || st.OciRuntimes[0].OciName != "runc" || st.OciRuntimes[0].OciVersion != "1.3.3" {
		t.Fatalf("OCI runtimes: %+v", st.OciRuntimes)
	}
	if got := RuntimeVersions(st); !slices.Equal(got, []string{"containerd 2.1.0", "runc 1.3.3"}) {
		t.Fatalf("versions: %q", got)
	}
	if !strings.Contains(log.String(), "containerd 2.1.0, runc 1.3.3") || strings.Contains(log.String(), "hunter2") {
		t.Fatalf("log: %s", log)
	}
	log.Reset()
	r.Sample(context.Background())
	if log.Len() != 0 {
		t.Fatalf("logged without a change: %s", log)
	}
}

// A runtime that does not answer has no version, the old one included, and the reason is
// logged once. It is asked again.
func TestRuntimeInfoError(t *testing.T) {
	f := newInfoFake()
	r, log := infoOf(f)
	r.Sample(context.Background())
	f.versionErr = errors.New("connection refused")
	log.Reset()
	r.Sample(context.Background())
	r.Sample(context.Background())
	if st := r.Stat(); st.RuntimeName != "" || st.RuntimeVersion != "" || st.OciRuntimes != nil || st.RuntimeError != "version: connection refused" || RuntimeVersions(st) != nil {
		t.Fatalf("got %+v", st)
	}
	if n := strings.Count(log.String(), "connection refused"); n != 1 {
		t.Fatalf("the reason was logged %d times: %s", n, log)
	}
	f.versionErr, f.version = nil, "2.1.1"
	r.Sample(context.Background())
	if st := r.Stat(); st.RuntimeVersion != "2.1.1" || st.RuntimeError != "" {
		t.Fatalf("after the runtime is back: %+v", st)
	}
	f.statusErr = errors.New("no status")
	r.Sample(context.Background())
	if st := r.Stat(); st.RuntimeVersion != "2.1.1" || st.RuntimeError != "status: no status" ||
		!slices.Equal(RuntimeVersions(st), []string{"containerd 2.1.1", "OCI runtime unknown"}) {
		t.Fatalf("status failed: %+v", st)
	}
}

func TestRuntimeInfoAgentStops(t *testing.T) {
	f := newInfoFake()
	r, _ := infoOf(f)
	r.Sample(context.Background())
	f.versionErr = context.Canceled
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r.Sample(ctx)
	if st := r.Stat(); st.RuntimeError != "" {
		t.Fatalf("got %+v", st)
	}
}

func TestRuntimeInfoNotReady(t *testing.T) {
	f := newInfoFake()
	r, log := infoOf(f)
	f.conditions = []*criapi.RuntimeCondition{nil, condition("NetworkReady", false)}
	r.Sample(context.Background())
	want := []string{"RuntimeReady: not reported", "NetworkReady: NotGood: because of it"}
	if st := r.Stat(); !slices.Equal(st.RuntimeNotReady, want) || st.RuntimeVersion != "2.1.0" {
		t.Fatalf("got %+v, want %q", st, want)
	}
	if !strings.Contains(log.String(), "not ready") {
		t.Fatalf("log: %s", log)
	}
	f.conditions = newInfoFake().conditions
	r.Sample(context.Background())
	if st := r.Stat(); len(st.RuntimeNotReady) != 0 || !strings.Contains(log.String(), "container runtime ready") {
		t.Fatalf("got %+v, log %s", st, log)
	}
}

// Each handler has the version of its own binary, the default handler is first, and one that is unknown says why.
func TestRuntimeInfoHandlers(t *testing.T) {
	f := newInfoFake()
	f.config = `{"containerd":{"defaultRuntimeName":"b","runtimes":{
		"a":{"runtimeType":"io.containerd.runc.v2","options":null},
		"b":{"runtimeType":"io.containerd.runc.v2","options":{"BinaryName":"/opt/runc"}},
		"c":{"runtimeType":"io.containerd.runc.v2","options":{"BinaryName":"crun"}},
		"d":{"runtimeType":"io.containerd.runc.v2","options":{"BinaryName":"old"}},
		"e":{"runtimeType":"io.containerd.other.v1"},
		"f":{"runtimeType":"io.containerd.runc.v2","runtimePath":"/opt/shim"},
		"g":{"runtimeType":"io.containerd.runc.v2"},
		"h":{"runtimeType":"io.containerd.runc.v2","options":{"BinaryName":"silent"}}}}}`
	f.features["/opt/runc"] = `{"annotations":{"org.opencontainers.runc.version":"1.2.8"}}`
	f.features["crun"] = `{"annotations":{"run.oci.crun.version":"1.20"}}`
	f.features["silent"] = `{}`
	r, _ := infoOf(f)
	r.Sample(context.Background())
	var got []string
	for _, o := range r.Stat().OciRuntimes {
		got = append(got, strings.Join([]string{o.OciHandler, o.OciName, o.OciVersion, o.OciError}, "|"))
	}
	want := []string{"b|runc|1.2.8|", "a|runc|1.3.3|", "c|crun|1.20|",
		"d|||old has no `features` command (runc does from 1.1), or could not be run",
		"e|||not run by runc's shim but by io.containerd.other.v1",
		"f|runc|1.3.3|", "g|runc|1.3.3|",
		"h|||silent does not tell its version (runc and crun do, youki does not)"}
	if !slices.Equal(got, want) {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
	const shim = "io.containerd.runc.v2"
	if asked := []string{shim + " /opt/runc", shim + " ", shim + " crun", shim + " old", "/opt/shim ", shim + " silent"}; !slices.Equal(f.asked, asked) {
		t.Fatalf("asked %q, want %q", f.asked, asked)
	}
	if v := RuntimeVersions(r.Stat()); !slices.Equal(v, []string{"containerd 2.1.0", "runc 1.2.8", "runc 1.3.3", "crun 1.20",
		"OCI runtime unknown (handler d)", "OCI runtime unknown (handler e)", "OCI runtime unknown (handler h)"}) {
		t.Fatalf("versions: %q", v)
	}
}

// A handler's name is what the node's configuration says, so it goes in one line like the
// other values of the stat. The handler is still the one configured under the longer name:
// its own binary, and its place first as the default handler.
func TestRuntimeInfoHandlerNameInOneLine(t *testing.T) {
	f := newInfoFake()
	f.config = `{"containerd":{"defaultRuntimeName":"x\ny","runtimes":{
		"runc":{"runtimeType":"io.containerd.runc.v2"},
		"x\ny":{"runtimeType":"io.containerd.runc.v2","options":{"BinaryName":"crun"}}}}}`
	f.features["crun"] = `{"annotations":{"run.oci.crun.version":"1.20"}}`
	r, _ := infoOf(f)
	r.Sample(context.Background())
	var got []string
	for _, o := range r.Stat().OciRuntimes {
		got = append(got, strings.Join([]string{o.OciHandler, o.OciName, o.OciVersion, o.OciError}, "|"))
	}
	want := []string{"x y|crun|1.20|", "runc|runc|1.3.3|"}
	if !slices.Equal(got, want) {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
	if v := RuntimeVersions(r.Stat()); !slices.Equal(v, []string{"containerd 2.1.0", "crun 1.20", "runc 1.3.3"}) {
		t.Fatalf("versions: %q", v)
	}
	// The name is what node list says when the version is not known.
	delete(f.features, "crun")
	r.Sample(context.Background())
	if v := RuntimeVersions(r.Stat()); !slices.Equal(v, []string{"containerd 2.1.0",
		"OCI runtime unknown (handler x y)", "runc 1.3.3"}) {
		t.Fatalf("versions without a version: %q", v)
	}
}

// A containerd before 2.0, or another runtime, still has its own version and readiness.
func TestRuntimeInfoWithoutIntrospection(t *testing.T) {
	f := newInfoFake()
	f.version, f.pluginErr = "1.7.24", &cri.StatusError{Code: 12, Message: "unknown method PluginInfo"}
	r, _ := infoOf(f)
	r.Sample(context.Background())
	st := r.Stat()
	if st.RuntimeVersion != "1.7.24" || st.RuntimeError != "" || len(st.OciRuntimes) != 1 || !strings.Contains(st.OciRuntimes[0].OciError, "from 2.0") {
		t.Fatalf("got %+v %+v", st, st.OciRuntimes)
	}
	for _, config := range []string{"", "runtime = \"toml\"", `{"containerd":{}}`} {
		f.config, f.asked = config, nil
		r.Sample(context.Background())
		if st := r.Stat(); len(st.OciRuntimes) != 1 || st.OciRuntimes[0].OciError != unknownOCIRuntimes || f.asked != nil {
			t.Fatalf("config %q: %+v", config, st.OciRuntimes)
		}
	}
}

// Slow answers do not add up without a limit, and the readiness is reported all the same.
func TestRuntimeInfoSlow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newInfoFake()
		var handlers []string
		for _, n := range []string{"a", "b", "c", "d", "e", "f"} {
			handlers = append(handlers, `"`+n+`":{"runtimeType":"io.containerd.runc.v2","options":{"BinaryName":"`+n+`"}}`)
		}
		f.config = `{"containerd":{"runtimes":{` + strings.Join(handlers, ",") + `}}}`
		f.pluginTakes, f.pluginErr = 10*time.Second, errors.New("receive timed out")
		f.conditions = nil
		r, _ := infoOf(f)
		start := time.Now()
		r.Sample(context.Background())
		st := r.Stat()
		if d := time.Since(start); d > 40*time.Second || len(st.RuntimeNotReady) != 2 || len(st.OciRuntimes) != 6 || !strings.HasPrefix(st.OciRuntimes[5].OciError, "not asked") {
			t.Fatalf("after %s: %+v", d, st)
		}
	})
}

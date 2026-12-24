package workload

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/on-keyday/kscale/cri"
	"github.com/on-keyday/kscale/protobuf/proto/containerd"
	criapi "github.com/on-keyday/kscale/protobuf/proto/cri"
	pbstat "github.com/on-keyday/kscale/protobuf/proto/stat"
)

// InfoRuntime is what RuntimeInfo asks the container runtime. cri.Client has it.
type InfoRuntime interface {
	Version(context.Context, *criapi.VersionRequest) (*criapi.VersionResponse, error)
	Status(context.Context, *criapi.StatusRequest) (*criapi.StatusResponse, error)
	// PluginInfo is containerd's own, on the socket of CRI.
	PluginInfo(context.Context, *containerd.PluginInfoRequest) (*containerd.PluginInfoResponse, error)
}

const (
	// RuntimeInfoInterval is how often the runtime is asked: it can be replaced, and the
	// OCI runtime below it even without a restart, while the agent runs.
	RuntimeInfoInterval = time.Minute
	// runtimeInfoTimeout is when no further call is made. The calls do not end with ctx,
	// but with the receive timeout of their connection.
	runtimeInfoTimeout = 30 * time.Second

	runcShim           = "io.containerd.runc.v2"
	grpcUnimplemented  = 12
	conditionRuntime   = "RuntimeReady"
	conditionNetwork   = "NetworkReady"
	runcVersionKey     = "org.opencontainers.runc.version"
	crunVersionKey     = "run.oci.crun.version"
	anyRuntimeRequest  = "containerd.types.RuntimeRequest"
	anyRuncOptions     = "containerd.runc.v1.Options"
	taskPluginType     = "io.containerd.runtime.v2"
	taskPluginID       = "task"
	statusInfoConfig   = "config" // of the CRI Status, verbose
	unknownOCIRuntimes = "this container runtime does not say which OCI runtimes it has"
)

// RuntimeInfo reports what runs the containers of the node: the container runtime and
// the OCI runtimes it uses, with their versions, and whether it is ready
// (docs/container-runtime.md). It only reports: a converge does not depend on it.
type RuntimeInfo struct {
	rt     InfoRuntime
	logger *slog.Logger

	mu   sync.Mutex
	last *pbstat.ContainerRuntimeStat // replaced, never changed
}

// NewRuntimeInfo asks rt once Run is called. rt should have a connection of its own: a
// call that times out ends the connection.
func NewRuntimeInfo(rt InfoRuntime, logger *slog.Logger) *RuntimeInfo {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &RuntimeInfo{rt: rt, logger: logger}
}

// Run asks every RuntimeInfoInterval until ctx ends.
func (r *RuntimeInfo) Run(ctx context.Context) {
	t := time.NewTicker(RuntimeInfoInterval)
	defer t.Stop()
	for {
		r.Sample(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Stat is the last answer, nil before the first. The caller must not change it.
func (r *RuntimeInfo) Stat() *pbstat.ContainerRuntimeStat {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.last
}

// Sample asks once, and logs what changed. Not for concurrent use.
func (r *RuntimeInfo) Sample(ctx context.Context) {
	callCtx, cancel := context.WithTimeout(ctx, runtimeInfoTimeout)
	defer cancel()
	now := r.ask(callCtx)
	if ctx.Err() != nil {
		return // the agent is stopping, which says nothing about the runtime
	}
	r.mu.Lock()
	was := r.last
	r.last = now
	r.mu.Unlock()
	if was == nil {
		was = &pbstat.ContainerRuntimeStat{}
	}

	if now.RuntimeError != was.RuntimeError && now.RuntimeError != "" {
		r.logger.Warn("workload: container runtime not read", "error", now.RuntimeError)
	}
	if now.RuntimeError != "" {
		return
	}
	versions := func(s *pbstat.ContainerRuntimeStat) string { return strings.Join(RuntimeVersions(s), ", ") }
	if v := versions(now); v != versions(was) {
		r.logger.Info("workload: container runtime", "versions", v)
	}
	for _, o := range now.OciRuntimes {
		if o.OciError != "" && !slices.ContainsFunc(was.OciRuntimes, func(w *pbstat.OciRuntimeStat) bool { return *w == *o }) {
			r.logger.Warn("workload: version of an OCI runtime not read", "handler", o.OciHandler, "error", o.OciError)
		}
	}
	switch {
	case slices.Equal(now.RuntimeNotReady, was.RuntimeNotReady):
	case len(now.RuntimeNotReady) > 0:
		r.logger.Warn("workload: container runtime not ready", "conditions", now.RuntimeNotReady)
	default:
		r.logger.Info("workload: container runtime ready")
	}
}

func (r *RuntimeInfo) ask(ctx context.Context) *pbstat.ContainerRuntimeStat {
	out := &pbstat.ContainerRuntimeStat{}
	v, err := r.rt.Version(ctx, &criapi.VersionRequest{Version: "v1"})
	if err != nil {
		out.RuntimeError = oneLine(fmt.Sprintf("version: %v", err))
		return out
	}
	out.RuntimeName, out.RuntimeVersion = oneLine(v.RuntimeName), oneLine(v.RuntimeVersion)
	st, err := r.rt.Status(ctx, &criapi.StatusRequest{Verbose: true})
	if err != nil {
		out.RuntimeError = oneLine(fmt.Sprintf("status: %v", err))
		out.OciRuntimes = []*pbstat.OciRuntimeStat{{OciError: out.RuntimeError}} // not known, which is not none
		return out
	}
	out.RuntimeNotReady = notReady(st.Status)
	out.OciRuntimes = r.ociRuntimes(ctx, st.Info[statusInfoConfig])
	return out
}

// notReady returns which of the two conditions that CRI requires do not hold, as
// "<condition>: <why>". One that is missing does not hold, as for the kubelet. Others,
// such as containerd's about deprecated settings, are not about being ready.
func notReady(st *criapi.RuntimeStatus) []string {
	var out []string
	for _, typ := range []string{conditionRuntime, conditionNetwork} {
		why := "not reported"
		if st != nil {
			for _, c := range st.Conditions {
				if c == nil || c.Type != typ {
					continue
				}
				if why = ""; !c.Status {
					why = c.Reason + ": " + c.Message
				}
			}
		}
		if why != "" {
			out = append(out, oneLine(typ+": "+why))
		}
	}
	return out
}

// runtimeHandlers is the part of containerd's CRI configuration that says what its
// handlers run. The rest is not kept: it can hold the logins of registries.
type runtimeHandlers struct {
	Containerd struct {
		DefaultRuntimeName string `json:"defaultRuntimeName"`
		Runtimes           map[string]struct {
			RuntimeType string `json:"runtimeType"`
			RuntimePath string `json:"runtimePath"`
			Options     struct {
				BinaryName string
			} `json:"options"`
		} `json:"runtimes"`
	} `json:"containerd"`
}

// ociRuntimes returns the OCI runtime of each handler in config: the default one, then the
// others by name. A handler's name is what the node's configuration says, so it is reported
// in one line, like the other values of the stat. Looking a handler up, and the order of the
// names, use the name as configured.
func (r *RuntimeInfo) ociRuntimes(ctx context.Context, config string) []*pbstat.OciRuntimeStat {
	var cfg runtimeHandlers
	if err := json.Unmarshal([]byte(config), &cfg); err != nil || len(cfg.Containerd.Runtimes) == 0 {
		return []*pbstat.OciRuntimeStat{{OciError: unknownOCIRuntimes}}
	}
	type command struct{ shim, binary string }
	asked := map[command]*pbstat.OciRuntimeStat{} // several handlers may differ in other options only
	var out []*pbstat.OciRuntimeStat
	names := slices.SortedFunc(maps.Keys(cfg.Containerd.Runtimes), func(a, b string) int {
		def := cfg.Containerd.DefaultRuntimeName
		return cmp.Or(-cmp.Compare(btoi(a == def), btoi(b == def)), cmp.Compare(a, b))
	})
	for _, name := range names {
		h := cfg.Containerd.Runtimes[name] // by the name the node configured, as the order above
		o := &pbstat.OciRuntimeStat{OciHandler: oneLine(name)}
		out = append(out, o)
		if h.RuntimeType != runcShim {
			o.OciError = oneLine(fmt.Sprintf("not run by runc's shim but by %s", h.RuntimeType))
			continue
		}
		cmd := command{h.RuntimeType, h.Options.BinaryName}
		if h.RuntimePath != "" {
			cmd.shim = h.RuntimePath
		}
		a := asked[cmd]
		if a == nil {
			a = &pbstat.OciRuntimeStat{}
			var err error
			if a.OciName, a.OciVersion, err = r.ociVersion(ctx, cmd.shim, cmd.binary); err != nil {
				a.OciError = oneLine(err.Error())
			}
			asked[cmd] = a
		}
		o.OciName, o.OciVersion, o.OciError = a.OciName, a.OciVersion, a.OciError
	}
	return out
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// ociVersion has containerd run `<binary> features` ("" = runc), which the versions are
// part of. The agent itself runs nothing, and binary is what containerd runs, by its
// search path and not by the agent's.
func (r *RuntimeInfo) ociVersion(ctx context.Context, shim, binary string) (name, version string, err error) {
	if ctx.Err() != nil {
		return "", "", errors.New("not asked: the container runtime took too long for the ones before")
	}
	req := &containerd.RuntimeRequest{RuntimePath: shim}
	if binary != "" {
		opts, err := (&containerd.RuncOptions{BinaryName: binary}).Append(nil)
		if err != nil {
			return "", "", err
		}
		req.Options = &containerd.Any{TypeUrl: anyRuncOptions, Value: opts}
	}
	command := cmp.Or(binary, "runc")
	body, err := req.Append(nil)
	if err != nil {
		return "", "", err
	}
	resp, err := r.rt.PluginInfo(ctx, &containerd.PluginInfoRequest{Type: taskPluginType, Id: taskPluginID,
		Options: &containerd.Any{TypeUrl: anyRuntimeRequest, Value: body}})
	if st := (*cri.StatusError)(nil); errors.As(err, &st) && st.Code == grpcUnimplemented {
		return "", "", errors.New("this container runtime does not tell the version (containerd does from 2.0)")
	}
	if err != nil {
		return "", "", err
	}
	var info containerd.RuntimeInfo
	if resp.Extra != nil {
		if err := info.Decode(resp.Extra.Value); err != nil {
			return "", "", fmt.Errorf("runtime info: %w", err)
		}
	}
	if info.Features == nil {
		return "", "", fmt.Errorf("%s has no `features` command (runc does from 1.1), or could not be run", command)
	}
	var features struct {
		Annotations map[string]string `json:"annotations"`
	}
	if err := json.Unmarshal(info.Features.Value, &features); err != nil {
		return "", "", fmt.Errorf("features of %s: %w", command, err)
	}
	for _, k := range []struct{ name, key string }{{"runc", runcVersionKey}, {"crun", crunVersionKey}} {
		if v := features.Annotations[k.key]; v != "" {
			return k.name, oneLine(v), nil
		}
	}
	return "", "", fmt.Errorf("%s does not tell its version (runc and crun do, youki does not)", command)
}

// RuntimeVersions is st for people: the container runtime, then each OCI runtime once,
// or "OCI runtime unknown" with the handler. Empty if the runtime is not known.
func RuntimeVersions(st *pbstat.ContainerRuntimeStat) []string {
	if st == nil || st.RuntimeName == "" && st.RuntimeVersion == "" {
		return nil
	}
	out := []string{strings.TrimSpace(st.RuntimeName + " " + st.RuntimeVersion)}
	for _, o := range st.OciRuntimes {
		if o == nil {
			continue
		}
		s := o.OciName + " " + o.OciVersion
		if o.OciVersion == "" {
			if s = "OCI runtime unknown"; o.OciHandler != "" {
				s += " (handler " + o.OciHandler + ")"
			}
		}
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

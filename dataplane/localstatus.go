package dataplane

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"time"

	"github.com/on-keyday/kscale/internal/buildinfo"
	"github.com/on-keyday/kscale/internal/safe"
)

// LocalStatusReporter is an optional Hooks capability: Run keeps the agent's
// LocalStatus in <DataDir>/status.<App>.json, so that something on the node (a
// release tool deciding whether to revert) can tell whether the dataplane runs
// without asking the control plane. "The unit is active" does not say so: an agent
// whose dataplane failed to start keeps running, to be reached and repaired.
//
// A file rather than systemd's Type=notify: an agent that is kept stopped, or whose
// control plane is away, is healthy without a dataplane, and must not be killed by a
// start timeout. The reader knows what it expects of the node; the file says what is.
type LocalStatusReporter interface {
	LocalStatus() LocalStatus
}

// LocalStatus is the dataplane's state as the Hooks report it.
type LocalStatus struct {
	AppStatus      string   `json:"app_status"`                // consts.AppStatus: "Running" = the dataplane is built
	Error          string   `json:"error,omitempty"`           // why the last start failed
	Degraded       string   `json:"degraded,omitempty"`        // the dataplane is built, but does not do its work: why
	LoadedObjects  []string `json:"loaded_objects,omitempty"`  // the eBPF objects it runs
	RefusedObjects []string `json:"refused_objects,omitempty"` // selected objects it could not run, and why
}

// localStatusFile is the file's content. A process that was killed leaves its file
// behind: only one whose PID is the unit's main process speaks for the running agent.
type localStatusFile struct {
	Version   int       `json:"version"`
	DpType    string    `json:"dp_type"`
	PID       int       `json:"pid"`
	Revision  string    `json:"revision,omitempty"`
	StartedAt time.Time `json:"started_at"`
	ChangedAt time.Time `json:"changed_at"` // when the content below last changed
	LocalStatus
}

// LocalStatusPath is where an agent keeps its LocalStatus.
func LocalStatusPath(cfg Config) string {
	return filepath.Join(cfg.DataDir, "status."+cfg.App+".json")
}

// localStatusInterval bounds how late the file is; it is written only on a change.
const localStatusInterval = time.Second

// startLocalStatus writes the status file now, replacing a previous process's, and
// again whenever the status changes, until ctx ends.
func startLocalStatus(ctx context.Context, cfg Config, logger *slog.Logger) {
	r, ok := cfg.Hooks.(LocalStatusReporter)
	if !ok {
		return
	}
	w := &localStatusWriter{path: LocalStatusPath(cfg), file: localStatusFile{
		Version: 1, DpType: cfg.Hooks.DpType(), PID: os.Getpid(), Revision: buildinfo.Read().Revision, StartedAt: time.Now().UTC(),
	}}
	update := func() {
		if err := w.update(r.LocalStatus(), time.Now().UTC()); err != nil {
			logger.Error("dataplane: write the local status", "path", w.path, "error", err)
		}
	}
	update()
	safe.Go(logger, "local-status", func() {
		t := time.NewTicker(localStatusInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				update()
			}
		}
	})
}

type localStatusWriter struct {
	path    string
	file    localStatusFile
	written bool
	lastErr string
}

// update writes st unless the file already says so. A failing write is retried on
// every call and returned only when the error changes.
func (w *localStatusWriter) update(st LocalStatus, now time.Time) error {
	if w.written && reflect.DeepEqual(st, w.file.LocalStatus) {
		return nil
	}
	next := w.file
	next.LocalStatus, next.ChangedAt = st, now
	data, err := json.MarshalIndent(&next, "", "  ")
	if err == nil {
		err = writeFileAtomic(w.path, append(data, '\n'), 0o644)
	}
	if err != nil {
		if err.Error() == w.lastErr {
			return nil
		}
		w.lastErr = err.Error()
		return err
	}
	w.file, w.written, w.lastErr = next, true, ""
	return nil
}

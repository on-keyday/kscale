package dataplane

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
)

// ServiceRecord extends a Restorable agent's checkpoint to what the control
// plane pushes over the agent's own RPC services (Config.RegisterExtra), which
// does not pass through Hooks: popcache's config, sites and wasm modules, dns's
// zone. The agent declares one Section per independently pushed part and wraps
// its handlers in Section.Record; the parts then follow the same rules as the
// Hooks' values (merge, settle, age, version).
//
// Its replay runs at a restore, after the Hooks' values and before Start. An
// error stops the restore before Start, as a refused Hooks value does. It runs
// under the checkpoint's lock, so it applies values without Section.Record.
type ServiceRecord struct {
	replay func(ctx context.Context, ac *AppliedConfig) error
	check  map[string]func(json.RawMessage) error
	cp     *checkpoint // nil until Run, and when nothing is checkpointed
}

// NewServiceRecord returns a record to pass as Config.Services.
func NewServiceRecord(replay func(ctx context.Context, ac *AppliedConfig) error) *ServiceRecord {
	return &ServiceRecord{replay: replay, check: map[string]func(json.RawMessage) error{}}
}

// Section is one part of the checkpoint that an agent's own service sets. T is
// kept as JSON.
type Section[T any] struct {
	name string
	rec  *ServiceRecord
}

// NewSection declares the section name of r. Call it before Run.
func NewSection[T any](r *ServiceRecord, name string) *Section[T] {
	r.check[name] = func(raw json.RawMessage) error {
		var v T
		return decodeStrict(raw, &v)
	}
	return &Section[T]{name: name, rec: r}
}

// Record runs call, which applies a push, and when it succeeds folds the push
// into the section with update. update sees the section as recorded so far (its
// zero value when there is none), runs more than once, and must only change its
// argument. The section is dropped once it is empty.
func (s *Section[T]) Record(call func() error, update func(*T)) error {
	if s.rec.cp == nil {
		return call()
	}
	return s.rec.cp.recordService(s.name, call, func(raw json.RawMessage) (json.RawMessage, error) {
		var v T
		if raw != nil {
			if err := decodeStrict(raw, &v); err != nil {
				return nil, err
			}
		}
		update(&v)
		return json.Marshal(v)
	})
}

// Applied returns the section of a checkpoint; false when it has none.
func (s *Section[T]) Applied(ac *AppliedConfig) (T, bool, error) {
	var v T
	raw, ok := ac.Services[s.name]
	if !ok {
		return v, false, nil
	}
	if err := decodeStrict(raw, &v); err != nil {
		return v, false, fmt.Errorf("section %q: %w", s.name, err)
	}
	return v, true, nil
}

// decodeStrict refuses a field this build does not know: a newer agent wrote it,
// and what it restricts would be lost without a word.
func decodeStrict(raw json.RawMessage, v any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return fmt.Errorf("trailing data")
	}
	return nil
}

// checkSections refuses a checkpoint with a section this agent cannot replay.
func (r *ServiceRecord) checkSections(ac *AppliedConfig) error {
	for name, raw := range ac.Services {
		var check func(json.RawMessage) error
		if r != nil {
			check = r.check[name]
		}
		if check == nil {
			return fmt.Errorf("section %q is not known to this agent", name)
		}
		if err := check(raw); err != nil {
			return fmt.Errorf("section %q: %w", name, err)
		}
	}
	return nil
}

// setService sets one section, in a map of its own: copies of an AppliedConfig
// share theirs. An empty value drops the section.
func (c *AppliedConfig) setService(name string, raw json.RawMessage) {
	next := make(map[string]json.RawMessage, len(c.Services)+1)
	for k, v := range c.Services {
		next[k] = v
	}
	switch string(raw) {
	case "", "null", "{}", "[]":
		delete(next, name)
	default:
		next[name] = raw
	}
	if len(next) == 0 {
		next = nil
	}
	c.Services = next
}

// recordService is record for a section of the agent's own services.
func (c *checkpoint) recordService(name string, call func() error, update func(json.RawMessage) (json.RawMessage, error)) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := call(); err != nil {
		if c.connected {
			// A section may hold several pushes (one per wasm module): another
			// one's success does not undo the refused one, so at settle the section
			// is what this process has applied, not only what the connection pushed.
			c.failedServices[name] = true
		}
		return err
	}
	parts := []*AppliedConfig{&c.cur, &c.applied}
	if c.connected {
		parts = append(parts, &c.session)
	}
	for _, part := range parts {
		raw, err := update(part.Services[name])
		if err != nil {
			// The value is applied; failing the push would only repeat it.
			c.logger.Error("dataplane: checkpoint section (the node will not restore this change)", "section", name, "error", err)
			return nil
		}
		part.setService(name, raw)
	}
	c.persistLocked(false, c.isSettledLocked())
	return nil
}

// Detached is an agent without a connection to a control plane: the
// DataplaneService Run would serve for cfg, and cfg's checkpoint with its restore
// timer. Exported for agents' tests, which act as the control plane.
type Detached struct {
	*dpService
}

// NewDetached starts cfg's checkpoint as Run does.
func NewDetached(ctx context.Context, cfg Config, logger *slog.Logger) *Detached {
	fileDir := ResolveFileDir(cfg)
	objects := newAgentObjects(ObjectDir(cfg), cfg.Hooks, logger)
	cp := startCheckpoint(ctx, cfg, fileDir, objects, logger)
	return &Detached{dpService: &dpService{hooks: cfg.Hooks, fileDir: fileDir, notices: newFileNotices(), objects: objects, cp: cp, runCtx: ctx, logger: logger}}
}

// Connect opens a control-plane connection, as far as the checkpoint is
// concerned. settle makes it count as one that stayed up, disconnect ends it.
func (d *Detached) Connect() (settle, disconnect func()) {
	gen := d.cp.markConnected()
	return func() { d.cp.settle(gen) }, func() { d.cp.markDisconnected(gen) }
}

package nodewatch

import (
	"context"
	"log/slog"
	"time"
)

// NoticeSink delivers a notice; nil error means delivered.
type NoticeSink interface {
	Send(ctx context.Context, n Notice) error
}

// LogSink only logs notices (no external channel configured).
type LogSink struct{ Logger *slog.Logger }

// Send logs n and always succeeds.
func (s LogSink) Send(ctx context.Context, n Notice) error {
	s.Logger.Info("nodewatch notice", "level", n.Level, "title", n.Title, "text", n.Text)
	return nil
}

// Monitor runs one monitoring pass: deterministic rules, then the model's pass (its
// notify call feeds Alerter.RecordLLM through the notify tool), then whatever
// notices the Alerter plans, delivered through Sink. Not safe for concurrent passes.
type Monitor struct {
	Agent   *Agent
	Rules   ToolCaller
	Alerter *Alerter
	Sink    NoticeSink
	Logger  *slog.Logger
	Now     func() time.Time // nil = time.Now

	// sources are the open_port source addresses redacted from notices, from the
	// last pass that could read open_port_list (kept when a read fails).
	sources []string
}

// RunPass runs one pass. A model failure is returned, but only after the rule
// notices were sent: an LLM outage must not silence a rule alert.
func (m *Monitor) RunPass(ctx context.Context) error {
	findings := CheckRules(ctx, m.Rules)
	if src, err := OpenPortSources(ctx, m.Rules); err != nil {
		m.Logger.Warn("nodewatch: open_port sources unreadable; redacting the last known", "error", err)
	} else {
		m.sources = src
	}
	agentErr := m.Agent.Run(ctx)
	now := time.Now
	if m.Now != nil {
		now = m.Now
	}
	for _, n := range m.Alerter.Plan(now(), findings) {
		if err := m.Sink.Send(ctx, redactSources(n, m.sources)); err != nil {
			m.Logger.Error("nodewatch: notice not delivered; retrying next pass", "title", n.Title, "error", err)
			continue
		}
		m.Alerter.Delivered(n)
		m.Logger.Info("nodewatch: notice delivered", "level", n.Level, "title", n.Title)
	}
	return agentErr
}

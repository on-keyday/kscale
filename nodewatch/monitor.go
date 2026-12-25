package nodewatch

import (
	"context"
	"log/slog"
	"sort"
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

	// Memory, if set, is the shared agent memory: what a pass remembered or forgot
	// goes to the operator as one notice. Consolidator is the agent Consolidate runs.
	Memory       *Memory
	Consolidator *Agent
	// ConsolidateTimeout bounds one Consolidate; 0 = DefaultConsolidateTimeout.
	ConsolidateTimeout time.Duration
	// consolidateTurn is the last consolidation run (numbered by consolidateSeq) that
	// was given a note, by the note's name. In memory only.
	consolidateTurn map[string]int
	consolidateSeq  int

	// MetricsScrape, if set, reads metricsgw's exposition for CheckMetrics.
	MetricsScrape func(context.Context) (string, error)
	// Egress, if set, judges the nodes' send rates in the same exposition; it needs
	// MetricsScrape.
	Egress *EgressRule
	// Builds, if set, judges the builds the nodes' agents run.
	Builds *BuildRule
	// Heartbeat, if set, is told what the passes and their deliveries came to. The
	// caller runs its Beat between passes.
	Heartbeat *Heartbeat

	// sources are the open_port source addresses redacted from notices, from the
	// last pass that could read open_port_list (kept when a read fails).
	sources []string

	// reconnectSince is when each finding with a Node was first seen, by its key, as of
	// the last pass (settleReconnected).
	reconnectSince map[string]time.Time
}

// Redact hides the open_port source addresses (as of the last pass that could
// read them) in a notice sent outside the monitor, e.g. by the edge pass.
func (m *Monitor) Redact(n Notice) Notice { return redactSources(n, m.sources) }

// RunPass runs one pass. A model failure is returned, but only after the rule
// notices were sent: an LLM outage must not silence a rule alert.
func (m *Monitor) RunPass(ctx context.Context) error {
	now := time.Now
	if m.Now != nil {
		now = m.Now
	}
	start := now()
	findings := CheckRules(ctx, m.Rules)
	if m.Builds != nil {
		findings = append(findings, m.Builds.Check(ctx, now(), m.Rules)...)
	}
	if m.MetricsScrape != nil {
		text, err := m.MetricsScrape(ctx)
		scrapedAt := now()
		scraped := func(context.Context) (string, error) { return text, err }
		findings = append(findings, CheckMetrics(ctx, m.Rules, scraped)...)
		if m.Egress != nil {
			findings = append(findings, m.Egress.Check(ctx, scrapedAt, m.Rules, scraped)...)
		}
	}
	m.settleReconnected(ctx, start, findings)
	sort.Slice(findings, func(i, j int) bool { return findings[i].Key < findings[j].Key })
	if src, err := OpenPortSources(ctx, m.Rules); err != nil {
		m.Logger.Warn("nodewatch: open_port sources unreadable; redacting the last known", "error", err)
	} else {
		m.sources = src
	}
	// The model may take minutes: a flood is reported before it runs.
	if m.Alerter.Urgent(findings) {
		m.send(ctx, m.Alerter.Plan(now(), findings))
	}
	agentErr := m.Agent.Run(ctx)
	m.send(ctx, m.Alerter.Plan(now(), findings))
	m.sendMemoryChanges(ctx, "nodewatch: memory updated", "")
	m.Heartbeat.passDone(start, now(), findings, agentErr)
	return agentErr
}

// send delivers what the Alerter planned; what fails is planned again next pass.
func (m *Monitor) send(ctx context.Context, notices []Notice) {
	undelivered := 0
	for _, n := range notices {
		if err := m.Sink.Send(ctx, redactSources(n, m.sources)); err != nil {
			undelivered++
			m.Heartbeat.DeliveryFailed(err)
			m.Logger.Error("nodewatch: notice not delivered; retrying next pass", "title", n.Title, "error", err)
			continue
		}
		m.Alerter.Delivered(n)
		m.Logger.Info("nodewatch: notice delivered", "level", n.Level, "title", n.Title)
	}
	m.Heartbeat.setUndelivered(sendAlerts, undelivered)
}

// sendMemoryChanges sends head, if any, and what the memory gained or lost since the last
// notice; undelivered changes are kept for the next one, head is not. Without either there
// is no notice.
func (m *Monitor) sendMemoryChanges(ctx context.Context, title, head string) {
	if m.Memory == nil {
		return
	}
	changes := m.Memory.TakeChanges()
	if len(changes) == 0 && head == "" {
		return
	}
	var lines []string
	if head != "" {
		m.Logger.Info(title, "result", head, "changes", len(changes))
		if len(changes) == 0 {
			head += "; no changes"
		}
		lines = append(lines, head)
	}
	for _, c := range changes {
		// Whole in the log: the notice may have no room for all of them.
		m.Logger.Info("nodewatch: memory change", "change", c)
		lines = append(lines, "- "+c)
	}
	n := Notice{Level: "info", Title: title, Text: m.Alerter.noticeText(lines, 0, "")}
	if err := m.Sink.Send(ctx, redactSources(n, m.sources)); err != nil {
		m.Logger.Error("nodewatch: memory notice not delivered; its changes are sent again next pass", "changes", len(changes), "error", err)
		m.Heartbeat.DeliveryFailed(err)
		if len(changes) > 0 {
			m.Memory.putBack(changes)
			m.Heartbeat.setUndelivered(sendMemory, 1)
		}
		return
	}
	m.Heartbeat.setUndelivered(sendMemory, 0)
	m.Logger.Info("nodewatch: memory notice delivered", "title", title, "changes", len(changes))
}

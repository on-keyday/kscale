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
	m.sendMemoryChanges(ctx, "nodewatch: memory updated")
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

const consolidatePrompt = `You are nodewatch, consolidating the shared memory of the kscale monitoring
agents (you and the edge agent). This run does not monitor: it only tidies the
memory shown below, so later runs start from notes that are few, current and right.
- Merge agent notes that say the same thing: remember one, forget the others.
- Check agent notes against the current state with the read-only tools; rewrite
  (remember under the same name) or forget the ones it contradicts, and call verify
  on the ones you confirmed — with the evidence, the tool you called and what it
  showed (that leaves the text as it is). A note you could not check, leave alone.
- Strip dates and "still true as of ..." phrasing from notes: when a note was last
  checked is tracked separately.
- Operator notes (op/) are not yours to change. If one looks outdated, remember a
  note named stale/<its name> saying why; the operator decides.
Finish with a one-line summary of what you changed.`

const consolidateUser = `Consolidate the shared memory now.`

// Consolidate runs the memory consolidation (Consolidator, with its own prompt) and
// sends what it changed as one notice. Like a pass, it must not run concurrently.
func (m *Monitor) Consolidate(ctx context.Context) error {
	if m.Memory == nil || m.Consolidator == nil {
		return nil
	}
	err := m.Consolidator.RunWith(ctx, consolidatePrompt, consolidateUser)
	m.sendMemoryChanges(ctx, "nodewatch: memory consolidated")
	return err
}

// sendMemoryChanges sends what the memory gained or lost since the last notice;
// undelivered changes are kept for the next one.
func (m *Monitor) sendMemoryChanges(ctx context.Context, title string) {
	if m.Memory == nil {
		return
	}
	changes := m.Memory.TakeChanges()
	if len(changes) == 0 {
		return
	}
	lines := make([]string, len(changes))
	for i, c := range changes {
		lines[i] = "- " + c
	}
	n := Notice{Level: "info", Title: title, Text: m.Alerter.noticeText(lines, 0, "")}
	if err := m.Sink.Send(ctx, redactSources(n, m.sources)); err != nil {
		m.Logger.Error("nodewatch: memory notice not delivered; retrying next pass", "error", err)
		m.Memory.putBack(changes)
		m.Heartbeat.DeliveryFailed(err)
		m.Heartbeat.setUndelivered(sendMemory, 1)
		return
	}
	m.Heartbeat.setUndelivered(sendMemory, 0)
	m.Logger.Info("nodewatch: memory notice delivered", "title", title, "changes", len(changes))
}

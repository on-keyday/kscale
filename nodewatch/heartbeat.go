package nodewatch

import (
	"context"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"
)

// HeartbeatLevel is the Level of a heartbeat: a sign of life for whoever watches that
// they keep coming, not something to show a human.
const HeartbeatLevel = "heartbeat"

// heartbeatErrBytes caps the error quoted in a heartbeat.
const heartbeatErrBytes = 200

// The senders of notices, as Heartbeat counts what each has undelivered.
const (
	sendAlerts = "alerts"
	sendMemory = "memory"
	sendEdge   = "edge"
)

// Heartbeat sends a sign of life through the same sink as the notices
// (docs/nodewatch-heartbeat.md): that no notice comes can then be told from notices
// that cannot come, by a receiver that misses it. It carries what the passes and the
// deliveries came to. It has no timer of its own: Beat runs between passes, so a pass
// that hangs stops it too. A nil *Heartbeat records and sends nothing. Not safe for
// concurrent use; the passes, which share one goroutine, are its only users.
type Heartbeat struct {
	Every    time.Duration // the least time between two delivered heartbeats
	Sink     NoticeSink
	Redact   func(Notice) Notice // nil = as is
	Logger   *slog.Logger
	Now      func() time.Time // nil = time.Now
	MaxBytes int              // caps the body; 0 = MaxNoticeBytes

	sent time.Time // last delivered heartbeat

	passStart, passEnd time.Time // last completed monitoring pass
	failedChecks       int       // its "check:" findings
	modelErr           error     // its model run

	undelivered map[string]int // by sender: notices the sink refused and that are still to be sent
	failures    int            // failed deliveries, heartbeats too, since the last delivered heartbeat
	lastErr     error          // the last of them
	lastErrAt   time.Time
}

func (h *Heartbeat) now() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

// passDone records a completed monitoring pass.
func (h *Heartbeat) passDone(start, end time.Time, findings []Finding, modelErr error) {
	if h == nil {
		return
	}
	h.passStart, h.passEnd, h.modelErr, h.failedChecks = start, end, modelErr, 0
	for _, f := range findings {
		if strings.HasPrefix(f.Key, "check:") {
			h.failedChecks++
		}
	}
}

// DeliveryFailed records a failed delivery. A sender that will try again also says what
// it has left, with setUndelivered.
func (h *Heartbeat) DeliveryFailed(err error) {
	if h == nil {
		return
	}
	h.failures++
	h.lastErr, h.lastErrAt = err, h.now()
}

// setUndelivered records how many notices sender could not deliver and will send again.
func (h *Heartbeat) setUndelivered(sender string, n int) {
	if h == nil {
		return
	}
	if h.undelivered == nil {
		h.undelivered = map[string]int{}
	}
	h.undelivered[sender] = n
}

// Beat sends a heartbeat if none was delivered in the last Every. One that is not
// delivered is due again at the next call.
func (h *Heartbeat) Beat(ctx context.Context) {
	if h == nil || ctx.Err() != nil {
		return
	}
	now := h.now()
	if !h.sent.IsZero() && now.Sub(h.sent) < h.Every {
		return
	}
	if err := h.Sink.Send(ctx, Notice{Level: HeartbeatLevel, Title: "nodewatch: heartbeat", Text: h.text()}); err != nil {
		h.DeliveryFailed(err)
		h.Logger.Error("nodewatch: heartbeat not delivered; retrying after the next pass", "error", err)
		return
	}
	h.sent = now
	h.failures, h.lastErr, h.lastErrAt = 0, nil, time.Time{}
}

func (h *Heartbeat) text() string {
	lines := []string{"last pass: none"}
	if !h.passEnd.IsZero() {
		model := "ok"
		if h.modelErr != nil {
			model = "failed" // why is in the log: the error may name the LLM server or hold its answer
		}
		lines = []string{
			fmt.Sprintf("last pass: %s, took %s", stamp(h.passEnd), h.passEnd.Sub(h.passStart).Round(time.Second)),
			fmt.Sprintf("failed checks: %d", h.failedChecks),
			"model: " + model,
		}
	}
	undelivered := 0
	for _, n := range h.undelivered {
		undelivered += n
	}
	lines = append(lines, fmt.Sprintf("undelivered notices: %d", undelivered))
	failed := fmt.Sprintf("failed deliveries since the last heartbeat: %d", h.failures)
	if h.lastErr != nil {
		failed += fmt.Sprintf(", last %s: %s", stamp(h.lastErrAt), h.quoteErr(h.lastErr))
	}
	max := h.MaxBytes
	if max <= 0 {
		max = MaxNoticeBytes
	}
	return capRunes(strings.Join(append(lines, failed), "\n"), max)
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// quoteErr renders an error on one line. It may hold what the command printed, so it is quoted, and redacted before it is cut: a cut address would no
// longer be recognized.
func (h *Heartbeat) quoteErr(err error) string {
	s := err.Error()
	if h.Redact != nil {
		s = h.Redact(Notice{Text: s}).Text
	}
	return capRunes(strconv.Quote(s), heartbeatErrBytes)
}

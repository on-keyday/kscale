package nodewatch

import (
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// MaxNoticeBytes caps a notice body: notification channels carry short messages
// (some are bounded by one transport datagram), and details stay readable through
// logs tail / monitor chat.
const MaxNoticeBytes = 800

// Notice is one notification to send. Level is info|warn|error.
type Notice struct {
	Level string
	Title string
	Text  string
	// commit records the notice as sent; run by Alerter.Delivered only after the
	// sink accepted it, so a failed delivery is planned again next pass.
	commit func()
}

// Alerter decides which notices a monitoring pass sends. Rule findings decide
// whether to alert; the model's judgement is attached as a labelled supplement, or
// sent alone at most once a day when it warns about something no rule covers.
//
//   - the set of finding keys changed since the last sent notice -> warn (something
//     new) or info (only resolutions)
//   - findings unchanged but still open for RemindAfter -> warn reminder
//   - no findings, but the model warned within DigestEvery -> one digest per DigestEvery
//
// State lives in memory only: after a restart, open findings are notified once more.
type Alerter struct {
	RemindAfter time.Duration
	DigestEvery time.Duration

	sent     map[string]Finding // finding set as of the last delivered change notice
	lastSent time.Time          // last delivered change/reminder notice

	passLLM    string    // this pass's model judgement (consumed by Plan)
	lastWarn   string    // latest model judgement at warning or above
	lastWarnAt time.Time //
	lastDigest time.Time
}

// NewAlerter returns an Alerter with the daily reminder / digest cadence.
func NewAlerter() *Alerter {
	return &Alerter{RemindAfter: 24 * time.Hour, DigestEvery: 24 * time.Hour, sent: map[string]Finding{}}
}

// RecordLLM records the model's judgement (its notify call) for the current pass.
func (a *Alerter) RecordLLM(now time.Time, severity, message string) {
	a.passLLM = message
	switch strings.ToLower(severity) {
	case "warn", "warning", "error", "critical":
		a.lastWarn, a.lastWarnAt = message, now
	}
}

// Delivered commits a notice returned by Plan once the sink accepted it.
func (a *Alerter) Delivered(n Notice) {
	if n.commit != nil {
		n.commit()
	}
}

// Plan returns the notices for this pass given the rule findings. It does not
// change what counts as "already sent"; Delivered does.
func (a *Alerter) Plan(now time.Time, findings []Finding) []Notice {
	llm := a.passLLM
	a.passLLM = ""

	cur := map[string]Finding{}
	for _, f := range findings {
		cur[f.Key] = f
	}
	var added []Finding
	for _, f := range findings {
		if _, ok := a.sent[f.Key]; !ok {
			added = append(added, f)
		}
	}
	var gone []string
	for k := range a.sent {
		if _, ok := cur[k]; !ok {
			gone = append(gone, k)
		}
	}
	sort.Strings(gone)

	commitChange := func() { a.sent, a.lastSent = cur, now }
	var lines []string

	switch {
	case len(added) > 0 || len(gone) > 0:
		level, title := "info", "nodewatch: resolved"
		if len(added) > 0 {
			level, title = "warn", fmt.Sprintf("nodewatch: %d new anomaly(s)", len(added))
		}
		for _, f := range added {
			lines = append(lines, "+ "+f.Text)
		}
		for _, k := range gone {
			lines = append(lines, "resolved: "+k)
		}
		if still := len(cur) - len(added); still > 0 {
			lines = append(lines, fmt.Sprintf("(%d still open)", still))
		}
		return []Notice{{Level: level, Title: title, Text: noticeText(lines, llm), commit: commitChange}}

	case len(cur) > 0 && now.Sub(a.lastSent) >= a.RemindAfter:
		for _, f := range findings {
			lines = append(lines, "- "+f.Text)
		}
		return []Notice{{Level: "warn", Title: fmt.Sprintf("nodewatch: %d anomaly(s) still open", len(cur)),
			Text: noticeText(lines, llm), commit: func() { a.lastSent = now }}}

	case len(cur) == 0 && a.lastWarn != "" && now.Sub(a.lastWarnAt) < a.DigestEvery &&
		(a.lastDigest.IsZero() || now.Sub(a.lastDigest) >= a.DigestEvery):
		return []Notice{{Level: "warn", Title: "nodewatch: daily LLM digest",
			Text: noticeText(nil, a.lastWarn), commit: func() { a.lastDigest = now }}}
	}
	return nil
}

// noticeText joins the rule lines and the labelled model judgement, capped at
// MaxNoticeBytes on a rune boundary.
func noticeText(lines []string, llm string) string {
	if llm != "" {
		lines = append(lines, "LLM (may be wrong): "+llm)
	}
	return capRunes(strings.Join(lines, "\n"), MaxNoticeBytes)
}

// capRunes truncates s to at most max bytes without splitting a rune, marking the cut.
func capRunes(s string, max int) string {
	if len(s) <= max {
		return s
	}
	const ell = "…"
	n := max - len(ell)
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + ell
}

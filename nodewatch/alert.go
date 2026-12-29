package nodewatch

import (
	"cmp"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// MaxNoticeBytes is the default cap on a notice body (Alerter.MaxBytes): channels
// carry bounded messages and may refuse longer ones, and details stay readable
// through logs tail / monitor chat.
const MaxNoticeBytes = 800

// truncatedMark ends a notice body cut as a last resort.
const truncatedMark = "…(truncated)"

// Notice is one notification to send. Level is info|warn|error, or HeartbeatLevel.
type Notice struct {
	Level string
	Title string
	Text  string
	// commit records the notice as sent; run by Alerter.Delivered only after the
	// sink accepted it, so a failed delivery is planned again next pass.
	commit func()
}

// Alerter decides which notices a monitoring pass sends. Rule findings decide
// whether to alert; the model's judgement is appended after the rule lines without a label, or
// sent alone at most once a day when it warns about something no rule covers.
//
//   - the set of finding keys changed since the last sent notice -> warn (something
//     new) or info (only resolutions); a finding whose Level rose counts as a change
//   - findings unchanged but still open for RemindAfter -> warn reminder
//   - no findings, but the model warned within DigestEvery -> one digest per DigestEvery
//
// State lives in memory only: after a restart, open findings are notified once more.
type Alerter struct {
	RemindAfter time.Duration
	DigestEvery time.Duration
	// MaxBytes caps a notice body. The model's text gets LLMBudget of it (the notify
	// tool refuses longer, so the model rewrites); rule lines fill the rest and fold
	// into "…and N more".
	MaxBytes int

	sent     map[string]Finding // finding set as of the last delivered change notice
	lastSent time.Time          // last delivered change/reminder notice

	passLLM    string    // this pass's model judgement (consumed by Plan)
	lastWarn   string    // latest model judgement at warning or above
	lastWarnAt time.Time //
	lastDigest time.Time
}

// NewAlerter returns an Alerter with the daily reminder / digest cadence.
func NewAlerter() *Alerter {
	return &Alerter{RemindAfter: 24 * time.Hour, DigestEvery: 24 * time.Hour, MaxBytes: MaxNoticeBytes, sent: map[string]Finding{}}
}

// LLMBudget is how many bytes of a notice the model's message may take: three
// quarters of MaxBytes, the rest kept for rule lines and labels.
func (a *Alerter) LLMBudget() int { return a.MaxBytes * 3 / 4 }

// RecordLLM records the model's judgement (its notify call) for the current pass.
func (a *Alerter) RecordLLM(now time.Time, severity, message string) {
	a.passLLM = message
	switch strings.ToLower(severity) {
	case "warn", "warning", "error", "critical":
		a.lastWarn, a.lastWarnAt = message, now
	}
}

// Urgent reports whether findings hold a flood that is new, or worse than last sent: one
// not to be kept waiting for the model.
func (a *Alerter) Urgent(findings []Finding) bool {
	return slices.ContainsFunc(findings, func(f Finding) bool {
		old, known := a.sent[f.Key]
		return noticeRank(f) == 0 && (!known || f.Level > old.Level)
	})
}

// Delivered commits a notice returned by Plan once the sink accepted it.
func (a *Alerter) Delivered(n Notice) {
	if n.commit != nil {
		n.commit()
	}
}

// Plan returns the notices for this pass given the rule findings. It does not
// change what counts as "already sent"; Delivered does. (Only a level that fell is
// forgotten here: there is no notice of it.)
func (a *Alerter) Plan(now time.Time, findings []Finding) []Notice {
	llm := a.passLLM
	a.passLLM = ""

	// What must be seen first comes first: the lines at the end may be folded away.
	findings = slices.DeleteFunc(slices.Clone(findings), func(f Finding) bool {
		_, told := a.sent[f.Key]
		return f.Settling && !told
	})
	for _, f := range findings {
		if old, told := a.sent[f.Key]; told && f.LevelFell && old.Level > f.Level {
			old.Level = f.Level
			a.sent[f.Key] = old
		}
	}
	news := func(f Finding) int { // new, worse, as last sent
		switch old, known := a.sent[f.Key]; {
		case !known:
			return 0
		case f.Level > old.Level:
			return 1
		}
		return 2
	}
	slices.SortStableFunc(findings, func(x, y Finding) int {
		return cmp.Or(cmp.Compare(noticeRank(x), noticeRank(y)), cmp.Compare(news(x), news(y)), cmp.Compare(y.Level, x.Level))
	})
	must := 0
	for _, f := range findings {
		if noticeRank(f) == 0 {
			must++
		}
	}

	cur := map[string]Finding{}
	var lines []string
	added, worse := 0, 0
	for _, f := range findings {
		told := f
		if old := a.sent[f.Key].Level; old > f.Level {
			told.Level = max(f.Level, min(old, f.KeepLevel))
		}
		cur[f.Key] = told
		switch n := news(f); {
		case n == 0:
			added++
			lines = append(lines, "+ "+f.Text)
		case n == 1:
			worse++
			lines = append(lines, "worse: "+f.Text)
		case noticeRank(f) == 0:
			lines = append(lines, "still: "+f.Text)
		}
	}
	still := len(cur) - len(lines)
	var gone []string
	for k := range a.sent {
		if _, ok := cur[k]; !ok {
			gone = append(gone, k)
		}
	}
	sort.Strings(gone)

	commitChange := func() { a.sent, a.lastSent = cur, now }

	switch {
	case added > 0 || worse > 0 || len(gone) > 0:
		level, title := "info", "nodewatch: resolved"
		if added > 0 {
			level, title = "warn", fmt.Sprintf("nodewatch: %d new anomaly(s)", added)
		} else if worse > 0 {
			level, title = "warn", fmt.Sprintf("nodewatch: %d anomaly(s) got worse", worse)
		}
		for _, k := range gone {
			lines = append(lines, "resolved: "+k)
		}
		if still > 0 {
			lines = append(lines, fmt.Sprintf("(%d still open)", still))
		}
		return []Notice{{Level: level, Title: title, Text: a.noticeText(lines, must, llm), commit: commitChange}}

	case len(cur) > 0 && now.Sub(a.lastSent) >= a.RemindAfter:
		lines = nil
		for _, f := range findings {
			lines = append(lines, "- "+f.Text)
		}
		return []Notice{{Level: "warn", Title: fmt.Sprintf("nodewatch: %d anomaly(s) still open", len(cur)),
			Text: a.noticeText(lines, must, llm), commit: func() { a.lastSent = now }}}

	case len(cur) == 0 && a.lastWarn != "" && now.Sub(a.lastWarnAt) < a.DigestEvery &&
		(a.lastDigest.IsZero() || now.Sub(a.lastDigest) >= a.DigestEvery):
		return []Notice{{Level: "warn", Title: "nodewatch: daily LLM digest",
			Text: a.noticeText(nil, 0, a.lastWarn), commit: func() { a.lastDigest = now }}}
	}
	return nil
}

// noticeRank orders the findings of a notice: a node flooding someone is what the
// operator must not miss (rank 0 is listed in every notice, and never folded away for
// the model's text), then that nobody is watching for it, then the rest, and last what
// build an agent runs: it lasts for days, and must not fold a node that is down away.
func noticeRank(f Finding) int {
	switch {
	case strings.HasPrefix(f.Key, "egress:"):
		return 0
	case strings.HasPrefix(f.Key, "check:egress"):
		return 1
	case strings.HasPrefix(f.Key, "build:"), f.Key == checkGoReleases:
		return 3
	}
	return 2
}

// noticeText builds a body within MaxBytes: the model text is kept whole
// (the notify tool held it to LLMBudget); rule lines take what is left, the ones
// that do not fit folded into "…and N more". The first must lines come before the
// model text: it is cut, or left out, when they would not fit beside it (they are only
// folded when they alone exceed MaxBytes, the last ones first). Only if the
// text still overflows (a model text that bypassed the budget) is it cut, with an
// explicit mark.
func (a *Alerter) noticeText(lines []string, must int, llm string) string {
	if must > 0 && llm != "" {
		need := 1 // the newline before the model text
		for _, l := range lines[:must] {
			need += len(l) + 1
		}
		if rest := len(lines) - must; rest > 0 {
			need += len(fmt.Sprintf("…and %d more", rest))
		}
		if left := a.MaxBytes - need; left < len(truncatedMark) {
			llm = ""
		} else {
			llm = capRunes(llm, left)
		}
	}
	tail := llm
	room := a.MaxBytes - len(tail)
	if tail != "" {
		room-- // the newline before it
	}
	total := -1
	for _, l := range lines {
		total += len(l) + 1
	}
	if total > room {
		// Longer lines than others may have (maxDiskLowText) must not fold those away.
		lines = slices.Clone(lines)
		for i := must; i < len(lines); i++ {
			lines[i] = cutWords(lines[i], len("worse: ")+maxAlertText)
		}
	}
	var kept []string
	used := 0
	for i, l := range lines {
		need := len(l)
		if len(kept) > 0 {
			need++
		}
		more := ""
		if rest := len(lines) - i - 1; rest > 0 {
			more = fmt.Sprintf("\n…and %d more", rest)
		}
		if used+need+len(more) > room {
			kept = append(kept, fmt.Sprintf("…and %d more", len(lines)-i))
			break
		}
		kept = append(kept, l)
		used += need
	}
	if tail != "" {
		kept = append(kept, tail)
	}
	s := strings.Join(kept, "\n")
	if len(s) <= a.MaxBytes {
		return s
	}
	n := a.MaxBytes - len(truncatedMark)
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + truncatedMark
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

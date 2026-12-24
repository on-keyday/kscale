package audit

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/on-keyday/kscale/logbuf"
)

func wantAll(t *testing.T, out string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Errorf("output lacks %q:\n%s", w, out)
		}
	}
}

func TestLoggerAuditWritesChange(t *testing.T) {
	var buf bytes.Buffer
	NewLoggerAudit(&buf).RecordChange(&ChangeRecord{
		Caller: "admin.example", Resource: "node_file", Action: "apply", Key: "motd",
		ExpectRevision: 41, Outcome: ChangeAllowed, Revision: 42, Secrets: "password=kept",
	})
	wantAll(t, buf.String(), "caller=admin.example", "resource=node_file", "action=apply", "key=motd",
		"expect_revision=41", "outcome=allowed", " revision=42", "secrets=\"password=kept\"")
}

// The runtime log level (logs set-level) must not turn the audit trail off.
func TestChangeLogIgnoresTheLogLevel(t *testing.T) {
	var trace, log bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelError}))
	a := WithChangeLog(NewLoggerAudit(&trace), logger)
	a.RecordChange(&ChangeRecord{Caller: "c", Resource: "vip", Action: "delete", Key: "k", Outcome: ChangeConflict, Err: errors.New("revision moved")})
	wantAll(t, log.String(), "level=INFO", ChangeMessage, "outcome=conflict", "key=k", `error="revision moved"`)
	if strings.Contains(log.String(), "revision=") {
		t.Errorf("a record without revisions prints one:\n%s", log.String())
	}
	if trace.Len() != 0 {
		t.Errorf("the change also went to the policy trace: %s", trace.String())
	}
	a.RecordPolicyStart(DecisionTypeAllow, &PolicyStartRecord{PolicyName: "p"})
	if trace.Len() == 0 {
		t.Error("policy records no longer reach the base audit")
	}
}

// Caller-controlled text neither starts a new log line nor grows one without bound.
func TestChangeTextIsEscapedAndBounded(t *testing.T) {
	for name, w := range map[string]func(*bytes.Buffer) Audit{
		"trace": func(b *bytes.Buffer) Audit { return NewLoggerAudit(b) },
		"log": func(b *bytes.Buffer) Audit {
			return WithChangeLog(NewLoggerAudit(nil), slog.New(slog.NewTextHandler(b, nil)))
		},
	} {
		var buf bytes.Buffer
		long := "a\nforged outcome=allowed " + strings.Repeat("あ", 100_000)
		w(&buf).RecordChange(&ChangeRecord{Key: long, Outcome: ChangeDenied, Err: errors.New(long)})
		if n := strings.Count(buf.String(), "\n"); n != 1 {
			t.Errorf("%s: %d lines, want 1", name, n)
		}
		if buf.Len() > 4*maxChangeText {
			t.Errorf("%s: %d bytes for one record", name, buf.Len())
		}
		wantAll(t, buf.String(), "(truncated)", "outcome=denied")
	}
}

// The cut never splits a character, wherever the limit falls in it.
func TestTruncatedTextIsValidUTF8(t *testing.T) {
	for pad := range utf8.UTFMax {
		for _, char := range []string{"é", "あ", "😀"} {
			got := truncateChangeText(strings.Repeat("a", pad) + strings.Repeat(char, maxChangeText))
			if !utf8.ValidString(got) || !strings.HasSuffix(got, "...(truncated)") {
				t.Errorf("%d bytes, then %s: %q", pad, char, got[len(got)-24:])
			}
		}
	}
}

// Who can cause a record decides what it can push out of the log's memory; its level,
// whether a reader of the warnings sees it.
func TestChangeLogLevelAndRetention(t *testing.T) {
	for _, c := range []struct {
		name     string
		rec      ChangeRecord
		level    string
		flooded  bool // a flood of it leaves the process's own lines
		retained bool
	}{
		{"denied", ChangeRecord{Outcome: ChangeDenied}, "WARN", true, true},
		{"allowed", ChangeRecord{Outcome: ChangeAllowed}, "INFO", true, true},
		{"conflict", ChangeRecord{Outcome: ChangeConflict}, "INFO", true, true},
		{"failed", ChangeRecord{Outcome: ChangeFailed}, "WARN", true, true},
		{"started", ChangeRecord{Outcome: ChangeStarted}, "INFO", true, false},
		{"without a caller", ChangeRecord{Outcome: ChangeAllowed, Cause: "expired"}, "INFO", false, true},
	} {
		var out bytes.Buffer
		buf := &logbuf.Buffer{}
		logger := slog.New(logbuf.NewHandler(slog.NewTextHandler(&out, nil), buf))
		logger.Error("own error")
		a := WithChangeLog(NewLoggerAudit(nil), logger)
		a.RecordChange(&ChangeRecord{Key: "earlier", Outcome: ChangeAllowed})
		a.RecordChange(&c.rec)
		wantAll(t, out.String(), "level="+c.level+" msg=\""+ChangeMessage)
		for range 1000 {
			a.RecordChange(&c.rec)
		}
		if got := len(buf.Tail(0, false, "own error", 0)) == 1; got != c.flooded {
			t.Errorf("%s: after a flood, own error retained = %v, want %v", c.name, got, c.flooded)
		}
		if got := len(buf.Tail(0, false, "earlier", 0)) == 1; got != (c.rec.Outcome == ChangeDenied || c.rec.Outcome == ChangeStarted || c.rec.Cause != "") {
			t.Errorf("%s: after a flood, an earlier change is retained = %v", c.name, got)
		}
		if got := len(buf.Tail(0, false, ChangeMessage, 0)) > 1; got != c.retained {
			t.Errorf("%s: retained = %v, want %v", c.name, got, c.retained)
		}
	}
}

func TestRecordUngated(t *testing.T) {
	RecordUngated(nil, ChangeRecord{}) // no recorder: nothing to do
	var buf bytes.Buffer
	a := NewLoggerAudit(&buf)
	RecordUngated(a, ChangeRecord{Key: "k1", Cause: "it expired"})
	RecordUngated(a, ChangeRecord{Key: "k2", Err: errors.New("disk full")})
	wantAll(t, buf.String(), `key=k1 outcome=allowed cause="it expired"`, `key=k2 outcome=failed error="disk full"`)
}

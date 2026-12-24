package audit

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"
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

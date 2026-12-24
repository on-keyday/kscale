package audit

import (
	"context"
	"log/slog"
	"time"
	"unicode/utf8"
)

// ChangeOutcome is how a mutating operation ended. The set is closed, so a reader
// of the records can select on it.
type ChangeOutcome string

const (
	ChangeAllowed  ChangeOutcome = "allowed"  // authorized, and the operation returned no error (a response may still report nodes it did not reach)
	ChangeDenied   ChangeOutcome = "denied"   // refused by the gate; the operation did not run
	ChangeConflict ChangeOutcome = "conflict" // the caller's precondition (expect_revision, expect_absent) did not hold
	ChangeFailed   ChangeOutcome = "failed"   // authorized, but the operation returned another error or panicked; it may have taken effect in part
)

// ChangeRecord is one mutating operation (apply, delete, ...) after it ended: who
// changed what, and how it ended. It names the object but carries none of the
// request's other values, which may be secret.
type ChangeRecord struct {
	Caller         string // CommonName of the caller's certificate; "" = unauthenticated
	Resource       string // resource name in the access definitions, e.g. "node_file"
	Action         string // action name in the access definitions, e.g. "apply"
	Key            string // the object acted on, as the caller spelled it; "" = the action has no key
	ExpectRevision uint64 // the caller's precondition; 0 = none
	ExpectAbsent   bool   // the caller's precondition: create only
	Outcome        ChangeOutcome
	Revision       uint64 // revision the object has now; 0 = not stored, or the action returns none. With ChangeFailed: stored, but not delivered to every node
	Secrets        string // which secrets an apply set, kept or left empty, e.g. "password=kept" (never their values); "" = the action does not say
	Err            error  // nil when Outcome is ChangeAllowed
}

// ChangeAudit records mutating operations.
type ChangeAudit interface {
	RecordChange(record *ChangeRecord)
}

// maxChangeText bounds the caller-controlled text in one logged record: a denied
// caller can send a key as large as an RPC body.
const maxChangeText = 512

func truncateChangeText(s string) string {
	if len(s) <= maxChangeText {
		return s
	}
	cut := maxChangeText
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "...(truncated)"
}

// changeAttrs renders a record; a precondition, revision or error that is not
// there is left out.
func changeAttrs(r *ChangeRecord) []slog.Attr {
	attrs := []slog.Attr{
		slog.String("caller", r.Caller),
		slog.String("resource", r.Resource),
		slog.String("action", r.Action),
		slog.String("key", truncateChangeText(r.Key)),
		slog.String("outcome", string(r.Outcome)),
	}
	if r.ExpectRevision != 0 {
		attrs = append(attrs, slog.Uint64("expect_revision", r.ExpectRevision))
	}
	if r.ExpectAbsent {
		attrs = append(attrs, slog.Bool("expect_absent", true))
	}
	if r.Revision != 0 {
		attrs = append(attrs, slog.Uint64("revision", r.Revision))
	}
	if r.Secrets != "" {
		attrs = append(attrs, slog.String("secrets", r.Secrets))
	}
	if r.Err != nil {
		attrs = append(attrs, slog.String("error", truncateChangeText(r.Err.Error())))
	}
	return attrs
}

// ChangeMessage is the message of every change record in the log.
const ChangeMessage = "audit: change"

type changeLogAudit struct {
	Audit
	handler slog.Handler
}

// WithChangeLog returns base with its change records written to logger instead,
// one Info record each. They are written whatever the log level is: the level can
// be changed at runtime, and must not turn the audit trail off.
func WithChangeLog(base Audit, logger *slog.Logger) Audit {
	return &changeLogAudit{Audit: base, handler: logger.Handler()}
}

func (a *changeLogAudit) RecordChange(record *ChangeRecord) {
	r := slog.NewRecord(time.Now(), slog.LevelInfo, ChangeMessage, 0)
	r.AddAttrs(changeAttrs(record)...)
	_ = a.handler.Handle(context.Background(), r)
}

package ca

import (
	"errors"
	"sync/atomic"

	"github.com/on-keyday/kscale/ca/storage"
	pbca "github.com/on-keyday/kscale/protobuf/proto/ca"
)

// Counts of what the CA was asked to do and how it ended, since the process started. The
// control plane exports them as metrics (cmd/controlplane/ca_operations.go).
//
// Both dimensions are fixed sets defined here. Nothing a peer sends (a role, an app, a common
// name, a token) becomes a value: a peer that is not authenticated yet could otherwise add a
// time series with every connection, and names would leave the control plane in its metrics.

// operation is what was asked of the CA.
type operation int

const (
	// opConnect is a handshake with a certificate, to use the control plane. A request that
	// names neither a bootstrap nor a renewal, or cannot be read, is counted here too.
	opConnect      operation = iota
	opBootstrap              // an enrollment with a bootstrap token
	opRenew                  // a renewal with a certificate that has not expired
	opRenewExpired           // a renewal with one that has (renew_expired.go)
	// opIssue is a certificate the control plane issues to another holder without a handshake
	// (replace.go). Its own (cp_identity.go) is not counted.
	opIssue
	opRevoke // the removal of a name's certificate
	numOperations
)

var operationNames = [numOperations]string{"connect", "bootstrap", "renew", "renew_expired", "issue", "revoke"}

// result is how an operation ended.
type result int

const (
	resultOK result = iota
	// resultInternal is a failure on the CA's side, and any error without a result of its own.
	resultInternal
	resultOnMigration
	resultCAExpired
	resultNotFound   // revoke: the name has no certificate
	resultIncomplete // the peer went away, or did not send its request in time
	resultBadRequest
	resultTokenInvalid
	resultNameNotAllowed
	resultNameInUse
	resultUsageMismatch
	resultCertUntrusted
	resultCertRevoked  // the name has no certificate any more
	resultCertReplaced // the name has another certificate (the serial or the content differs)
	resultCertExpired
	resultRenewWindowPassed
	resultRenewalNotAllowed
	numResults
)

var resultNames = [numResults]string{
	"ok", "internal", "on_migration", "ca_expired", "not_found", "incomplete", "bad_request",
	"token_invalid", "name_not_allowed", "name_in_use", "usage_mismatch", "cert_untrusted",
	"cert_revoked", "cert_replaced", "cert_expired", "renew_window_passed", "renewal_not_allowed",
}

// codeResults is the result for each code a client can be refused with. REJECT_CERT_NOT_CURRENT
// is told apart further by resultOf.
var codeResults = map[pbca.HandshakeRejectCode]result{
	pbca.HandshakeRejectCode_REJECT_ON_MIGRATION:        resultOnMigration,
	pbca.HandshakeRejectCode_REJECT_INTERNAL:            resultInternal,
	pbca.HandshakeRejectCode_REJECT_BAD_REQUEST:         resultBadRequest,
	pbca.HandshakeRejectCode_REJECT_TOKEN_INVALID:       resultTokenInvalid,
	pbca.HandshakeRejectCode_REJECT_NAME_NOT_ALLOWED:    resultNameNotAllowed,
	pbca.HandshakeRejectCode_REJECT_NAME_IN_USE:         resultNameInUse,
	pbca.HandshakeRejectCode_REJECT_USAGE_MISMATCH:      resultUsageMismatch,
	pbca.HandshakeRejectCode_REJECT_CERT_UNTRUSTED:      resultCertUntrusted,
	pbca.HandshakeRejectCode_REJECT_CERT_NOT_CURRENT:    resultCertReplaced,
	pbca.HandshakeRejectCode_REJECT_CERT_EXPIRED:        resultCertExpired,
	pbca.HandshakeRejectCode_REJECT_RENEW_WINDOW_PASSED: resultRenewWindowPassed,
	pbca.HandshakeRejectCode_REJECT_CA_EXPIRED:          resultCAExpired,
	pbca.HandshakeRejectCode_REJECT_RENEWAL_NOT_ALLOWED: resultRenewalNotAllowed,
}

// possible reports whether r is among the results counted for op; count takes another one for
// resultInternal. All handshakes share one set, so some of their pairs stay 0 for good.
func (op operation) possible(r result) bool {
	switch op {
	case opIssue:
		return r == resultOK || r == resultInternal || r == resultOnMigration || r == resultCAExpired
	case opRevoke:
		return r == resultOK || r == resultInternal || r == resultOnMigration || r == resultNotFound
	default: // a handshake
		return r != resultNotFound
	}
}

// connectionError is a message that could not be exchanged with the peer: the connection
// ended, or the peer was silent for too long. The request was not at fault, nor the CA.
type connectionError struct{ err error }

func (e *connectionError) Error() string { return e.err.Error() }
func (e *connectionError) Unwrap() error { return e.err }

func resultOf(op operation, err error) result {
	var conn *connectionError
	switch {
	case err == nil:
		return resultOK
	case errors.As(err, &conn):
		return resultIncomplete
	case op == opRevoke && errors.Is(err, storage.ErrNotExist):
		return resultNotFound
	}
	code := rejectCodeOf(err)
	if code == pbca.HandshakeRejectCode_REJECT_CERT_NOT_CURRENT && errors.Is(err, storage.ErrNotExist) {
		return resultCertRevoked
	}
	if r, ok := codeResults[code]; ok {
		return r
	}
	return resultInternal
}

// sessionCloseReasons are the reasons of SessionGuard's closes, with their names in the counts.
var sessionCloseReasons = [...]struct{ reason, name string }{
	{SessionClosedRevoked, "revoked"},
	{SessionClosedExpired, "expired"},
	{SessionClosedReplaced, "replaced"},
}

// outcomes holds the counts. Its zero value is ready for use.
type outcomes struct {
	operations    [numOperations][numResults]atomic.Uint64
	sessionCloses [len(sessionCloseReasons)]atomic.Uint64
}

func (o *outcomes) count(op operation, err error) {
	r := resultOf(op, err)
	if !op.possible(r) {
		r = resultInternal
	}
	o.operations[op][r].Add(1)
}

func (o *outcomes) countSessionClose(reason string) {
	for i, r := range sessionCloseReasons {
		if r.reason == reason {
			o.sessionCloses[i].Add(1)
		}
	}
}

// OperationCount is how many times an operation of the CA ended with a result.
type OperationCount struct {
	Operation, Result string
	Count             uint64
}

// OperationCounts returns the count of every result each operation can end with, also those
// that are 0. The set of pairs never changes.
func (ca *CA) OperationCounts() []OperationCount {
	var counts []OperationCount
	for op := range numOperations {
		for r := range numResults {
			if op.possible(r) {
				counts = append(counts, OperationCount{operationNames[op], resultNames[r], ca.outcomes.operations[op][r].Load()})
			}
		}
	}
	return counts
}

// SessionCloseCount is how many admitted connections the SessionGuard closed for a reason.
type SessionCloseCount struct {
	Reason string
	Count  uint64
}

// SessionCloseCounts returns the count of every reason, also those that are 0.
func (ca *CA) SessionCloseCounts() []SessionCloseCount {
	var counts []SessionCloseCount
	for i, r := range sessionCloseReasons {
		counts = append(counts, SessionCloseCount{r.name, ca.outcomes.sessionCloses[i].Load()})
	}
	return counts
}

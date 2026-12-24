package ca

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/on-keyday/kscale/ca/storage"
	"github.com/on-keyday/kscale/ca/tokenwire"
	pbca "github.com/on-keyday/kscale/protobuf/proto/ca"
)

// Bootstrap tokens: one secret enrolls one name.
//
// A token is 16 random bytes. Its id is public: the start of the token's SHA-256, so
// whoever holds a token file can tell which token it is, and logs, the list and a revoke
// name the token without showing it. The CA keeps only the hash.
//
// When a token is spent. An enrollment that fails a check (a wrong name suffix, another
// app, a bad signature, a name in use) does not touch the token; the next attempt may get
// it right. When every check has passed, the token is bound to the name in the same step
// that issues the certificate (caLock is held over both, and the record is on disk
// before the certificate is), so it never enrolls two names, a crash in between included.
//
// Bound is not yet spent. The certificate goes out in one datagram, and neither side
// learns that it was lost, or that the client failed to save it; the name then holds a
// certificate nobody has the key of. So until that certificate is presented for the first
// time (certPresented, the same evidence that ends the grace of a renewal, renew_grace.go),
// the same token may enroll the same name again, which replaces the certificate. This ends
// early when the token expires, when the name's certificate is no longer the one
// issued with the token (revoked, enrolled again), or after maxTokenCertificates.
//
// What this costs: whoever steals the token between the enrollment and the first
// handshake can take the name over. The rightful client is then refused with
// REJECT_CERT_NOT_CURRENT, the replacement is logged, and Certificates counts it. Before the
// enrollment a stolen token could do that anyway.
//
// A record stays for tokenRecordRetention past the token's expiry, to tell who used it. It
// is a blob in the CA storage, so tokens and records survive a restart. Failed attempts are
// counted in memory only: a client that retries must not make the control plane write to
// disk each time.

const (
	// tokenRecordRetention is the default lifetime of a certificate (7 days).
	tokenRecordRetention = 7 * 24 * time.Hour
	// tokenBlobSlack keeps the storage from expiring a record before
	// DeleteExpiredBootstrapTokens deletes it: DeleteExpired forgets a blob but leaves its file.
	tokenBlobSlack = 24 * time.Hour
	// maxTokenCertificates bounds how many certificates a client that keeps losing them gets.
	maxTokenCertificates = 5
)

type bootstrapToken struct {
	rec tokenwire.TokenRecord // as on disk, unless a write failed

	// unsaved: the token was used or revoked, but writing that failed. retryClosedTokens writes
	// it, and so does revoking a revoked token again.
	unsaved bool
	// forgotten: the storage has no record of the token, so a restart refuses it as unknown.
	forgotten bool

	// Since the control plane started.
	failures      uint32
	lastFailure   string
	lastFailureAt time.Time
	expiryLogged  bool
}

// BootstrapTokenState is what became of a token.
type BootstrapTokenState string

const (
	BootstrapTokenUnused BootstrapTokenState = "unused"
	// BootstrapTokenUnconfirmed: a certificate was issued with it, and has not been presented
	// yet. Until it is (or the token expires) the token can enroll the same name again.
	BootstrapTokenUnconfirmed BootstrapTokenState = "unconfirmed"
	BootstrapTokenUsed        BootstrapTokenState = "used"
	BootstrapTokenRevoked     BootstrapTokenState = "revoked"
	// BootstrapTokenExpired: it expired without being used.
	BootstrapTokenExpired BootstrapTokenState = "expired"
)

// BootstrapTokenInfo describes a token without its secret. A zero time means that it did
// not happen.
type BootstrapTokenInfo struct {
	ID               string
	State            BootstrapTokenState
	App              string
	CommonNameSuffix string
	IssuedAt         time.Time
	ExpiresAt        time.Time
	CertValidity     time.Duration // of the certificates issued with it

	UsedBy   string // the common name it enrolled
	UsedAt   time.Time
	UsedFrom string // the address the (last) enrollment came from
	// Certificates counts the ones issued with it. Each replaced the one before, which had
	// not been presented.
	Certificates int
	ConfirmedAt  time.Time // when the certificate was first presented
	RevokedAt    time.Time

	// Attempts that were refused, since the control plane started.
	FailedAttempts uint32
	LastFailure    string
	LastFailureAt  time.Time
}

// IsBootstrapTokenID reports whether s has the form of a token's id. A caller checks it before
// it logs what it was given as an id: the token itself, pasted by mistake, has another form.
func IsBootstrapTokenID(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 8
}

// BootstrapTokenID is the public id of token.
func BootstrapTokenID(token []byte) string {
	sum := sha256.Sum256(token)
	return hex.EncodeToString(sum[:8])
}

func (ca *CA) tokenManagerID() storage.ManagerID {
	h := sha256.New()
	h.Write([]byte("kscale/ca: bootstrap tokens\x00"))
	h.Write(ca.mgrID.Id[:])
	var id storage.ManagerID
	copy(id.Id[:], h.Sum(nil))
	return id
}

func unixMilli(ms uint64) time.Time {
	if ms == 0 {
		return time.Time{}
	}
	return time.UnixMilli(int64(ms))
}

func (t *bootstrapToken) expired(now time.Time) bool {
	return now.After(unixMilli(t.rec.ExpiresAt))
}

// open reports whether the token can still enroll some name (or, once bound, its name).
func (t *bootstrapToken) open(now time.Time) bool {
	return !t.expired(now) && (t.rec.Status == tokenwire.TokenState_Unused || t.rec.Status == tokenwire.TokenState_Unconfirmed)
}

func (t *bootstrapToken) info(id string, now time.Time) BootstrapTokenInfo {
	i := BootstrapTokenInfo{
		ID: id, App: string(t.rec.App), CommonNameSuffix: string(t.rec.CnSuffix),
		IssuedAt: unixMilli(t.rec.IssuedAt), ExpiresAt: unixMilli(t.rec.ExpiresAt), CertValidity: time.Duration(t.rec.CertValidityNs),
		UsedBy: string(t.rec.UsedBy), UsedAt: unixMilli(t.rec.UsedAt), UsedFrom: string(t.rec.UsedFrom),
		Certificates:   int(t.rec.CertCount),
		FailedAttempts: t.failures, LastFailure: t.lastFailure, LastFailureAt: t.lastFailureAt,
	}
	switch t.rec.Status {
	case tokenwire.TokenState_Unused:
		i.State = BootstrapTokenUnused
		if t.expired(now) {
			i.State = BootstrapTokenExpired
		}
	case tokenwire.TokenState_Unconfirmed:
		i.State = BootstrapTokenUnconfirmed
	case tokenwire.TokenState_Used:
		i.State = BootstrapTokenUsed
		i.ConfirmedAt = unixMilli(t.rec.ClosedAt)
	case tokenwire.TokenState_Revoked:
		i.State = BootstrapTokenRevoked
		i.RevokedAt = unixMilli(t.rec.ClosedAt)
	default:
		i.State = BootstrapTokenState(t.rec.Status.String())
	}
	return i
}

// loadBootstrapTokens reads the records back at start-up. One that cannot be read is
// reported and left out, so its token is refused.
func (ca *CA) loadBootstrapTokens() {
	mgr := ca.tokenManagerID()
	for _, idx := range ca.storage.ListBlobs(mgr) {
		id := string(idx.Name.Name)
		t := &bootstrapToken{}
		body, err := ca.storage.LoadBlob(mgr, id)
		if err == nil {
			err = t.rec.DecodeExact(body)
		}
		if err != nil {
			slog.Error("a bootstrap token's record cannot be read; the token is refused and not listed", "token_id", id, "error", err)
			continue
		}
		ca.tokens[id] = t
	}
}

// putToken writes rec as id's record. The caller saves the CA state, also after an error, and
// decides what the copy in memory becomes when the write fails. caLock held.
func (ca *CA) putToken(id string, rec tokenwire.TokenRecord) error {
	body, err := rec.Append(nil)
	if err != nil {
		return fmt.Errorf("failed to encode bootstrap token record: %w", err)
	}
	validity := storage.ValidityInfo{
		NotBefore: unixMilli(rec.IssuedAt).Add(-CertBackdate),
		NotAfter:  unixMilli(rec.ExpiresAt).Add(tokenRecordRetention + tokenBlobSlack),
	}
	mgr := ca.tokenManagerID()
	// Asked of the storage, not of ca.tokens: closeToken may have deleted the record.
	if _, err = ca.storage.GetBlobRawIndex(mgr, id); err == nil {
		err = ca.storage.UpdateBlob(mgr, id, validity, body)
	} else if errors.Is(err, storage.ErrNotExist) {
		err = ca.storage.SaveBlob(mgr, id, validity, body)
	}
	if err != nil {
		return fmt.Errorf("failed to save bootstrap token record: %w", err)
	}
	return nil
}

// GenerateBootstrapToken issues a token that enrolls one name ending in commonNameSuffix
// for app, within duration. BootstrapTokenID gives its id.
func (ca *CA) GenerateBootstrapToken(duration time.Duration, app string, commonNameSuffix string, certExp time.Duration) ([]byte, error) {
	token := make([]byte, 16)
	if _, err := rand.Read(token); err != nil {
		return nil, fmt.Errorf("failed to generate bootstrap token: %w", err)
	}
	id := BootstrapTokenID(token)
	ca.caLock.Lock()
	defer ca.caLock.Unlock()
	if ca.storage == nil { // on migration, storage can be nil
		return nil, ErrOnMigration
	}
	if _, exists := ca.tokens[id]; exists {
		return nil, fmt.Errorf("bootstrap token id %s is taken; try again", id)
	}
	now := ca.clock()
	exp := now.Add(duration)
	t := &bootstrapToken{rec: tokenwire.TokenRecord{
		Version: 1, TokenSha256: sha256.Sum256(token),
		IssuedAt: uint64(now.UnixMilli()), ExpiresAt: uint64(exp.UnixMilli()), CertValidityNs: uint64(certExp),
	}}
	if !t.rec.SetApp([]byte(app)) || !t.rec.SetCnSuffix([]byte(commonNameSuffix)) {
		return nil, errors.New("the app or the common name suffix of a bootstrap token is longer than 255 bytes")
	}
	if err := errors.Join(ca.putToken(id, t.rec), ca.saveCAState()); err != nil {
		return nil, err
	}
	ca.tokens[id] = t
	slog.Info("bootstrap token issued", "token_id", id, "usage", app, "common_name_suffix", commonNameSuffix, "expires_at", exp)
	return token, nil
}

// ListBootstrapTokens returns every token whose record is still kept, the newest first.
func (ca *CA) ListBootstrapTokens() []BootstrapTokenInfo {
	ca.caLock.Lock()
	defer ca.caLock.Unlock()
	now := ca.clock()
	infos := make([]BootstrapTokenInfo, 0, len(ca.tokens))
	for id, t := range ca.tokens {
		infos = append(infos, t.info(id, now))
	}
	slices.SortFunc(infos, func(a, b BootstrapTokenInfo) int {
		if c := b.IssuedAt.Compare(a.IssuedAt); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return infos
}

// BootstrapToken returns the token with id.
func (ca *CA) BootstrapToken(id string) (_ BootstrapTokenInfo, ok bool) {
	ca.caLock.Lock()
	defer ca.caLock.Unlock()
	t, ok := ca.tokens[id]
	if !ok {
		return BootstrapTokenInfo{}, false
	}
	return t.info(id, ca.clock()), true
}

// GetBootstrapTokenCount counts the tokens that are unused and not expired.
func (ca *CA) GetBootstrapTokenCount() int {
	ca.caLock.Lock()
	defer ca.caLock.Unlock()
	now := ca.clock()
	n := 0
	for _, t := range ca.tokens {
		if t.rec.Status == tokenwire.TokenState_Unused && t.open(now) {
			n++
		}
	}
	return n
}

// RevokeBootstrapToken makes the token with id unusable. A token that cannot enroll
// anything any more is an error that says what became of it. Revoking does not touch a
// certificate issued with the token; UsedBy of the result names it.
//
// When the write fails the token is revoked all the same: a disk that is full must not keep a
// token that got out usable. The error says whether a restart may bring it back (closeToken).
// The write is retried (retryClosedTokens), also by revoking the token again.
func (ca *CA) RevokeBootstrapToken(id string) (BootstrapTokenInfo, error) {
	ca.caLock.Lock()
	defer ca.caLock.Unlock()
	if ca.storage == nil { // on migration, storage can be nil
		return BootstrapTokenInfo{}, ErrOnMigration
	}
	t, ok := ca.tokens[id]
	if !ok {
		return BootstrapTokenInfo{}, fmt.Errorf("no bootstrap token with id %q", id)
	}
	now := ca.clock()
	revokedAt := now
	if t.unsaved && t.rec.Status == tokenwire.TokenState_Revoked {
		revokedAt = unixMilli(t.rec.ClosedAt)
	} else if !t.open(now) {
		i := t.info(id, now)
		at := func(t time.Time) string { return t.UTC().Format(time.RFC3339) }
		switch {
		case i.State == BootstrapTokenRevoked:
			return i, fmt.Errorf("bootstrap token %s was already revoked at %s", id, at(i.RevokedAt))
		case i.UsedBy != "":
			return i, fmt.Errorf("bootstrap token %s was already used at %s by %q; to take that name out, delete its certificate", id, at(i.UsedAt), i.UsedBy)
		default:
			return i, fmt.Errorf("bootstrap token %s already expired at %s", id, at(i.ExpiresAt))
		}
	}
	err := errors.Join(ca.closeToken(id, t, tokenwire.TokenState_Revoked, revokedAt), ca.saveCAState())
	switch {
	case err == nil:
	case !t.unsaved:
		return t.info(id, now), fmt.Errorf("bootstrap token %s is revoked for good, but saving the CA state after it failed: %w", id, err)
	case t.forgotten:
		return t.info(id, now), fmt.Errorf("bootstrap token %s is revoked for good, but its record could not be written and was deleted instead; the control plane keeps trying to write it, and until then a restart takes the token off the list: %w", id, err)
	default:
		return t.info(id, now), fmt.Errorf("bootstrap token %s is revoked, but perhaps only until the control plane restarts, because writing the revocation to disk failed; the control plane keeps trying, and revoking the token again tries at once: %w", id, err)
	}
	slog.Info("bootstrap token revoked", "token_id", id, "used_by", string(t.rec.UsedBy))
	return t.info(id, now), nil
}

// closeToken records that t was used or revoked at now, in memory also when the write fails.
// The caller saves the CA state. caLock held.
func (ca *CA) closeToken(id string, t *bootstrapToken, status tokenwire.TokenState, now time.Time) error {
	t.rec.Status = status
	t.rec.ClosedAt = uint64(now.UnixMilli())
	return ca.writeClosedToken(id, t)
}

// writeClosedToken writes the record of t, which was used or revoked. When that fails, the
// record on disk still says that the token can enroll a name, so it is deleted: that works
// on a full disk too (rewriteIndex in ca/storage), and a restart then refuses the token as
// unknown. caLock held.
func (ca *CA) writeClosedToken(id string, t *bootstrapToken) error {
	err := ca.putToken(id, t.rec)
	t.unsaved, t.forgotten = err != nil, false
	if err == nil {
		return nil
	}
	delErr := ca.storage.DeleteBlob(ca.tokenManagerID(), id)
	if delErr == nil || errors.Is(delErr, storage.ErrNotExist) {
		t.forgotten = true
		return err
	}
	return errors.Join(err, fmt.Errorf("failed to delete the bootstrap token record: %w", delErr))
}

// retryClosedTokens writes the records that closeToken could not, and reports whether it
// tried any. The caller saves the CA state. caLock held.
func (ca *CA) retryClosedTokens(logger *slog.Logger) (tried bool) {
	for id, t := range ca.tokens {
		if !t.unsaved {
			continue
		}
		tried = true
		if err := ca.writeClosedToken(id, t); err != nil {
			logger.Error("still cannot write that a bootstrap token was used or revoked", "token_id", id, "usable_after_restart", !t.forgotten && !t.expired(ca.clock()), "error", err)
			continue
		}
		logger.Info("wrote that a bootstrap token was used or revoked, which had failed before", "token_id", id)
	}
	return tried
}

// RevokeBootstrapTokensAfterRestore revokes every token that could still enroll a name.
// The backup a CA was restored from does not know which of them were used or revoked since.
func (ca *CA) RevokeBootstrapTokensAfterRestore() error {
	ca.caLock.Lock()
	defer ca.caLock.Unlock()
	if ca.storage == nil { // on migration, storage can be nil
		return ErrOnMigration
	}
	now := ca.clock()
	var errs []error
	for id, t := range ca.tokens {
		if t.open(now) {
			errs = append(errs, ca.closeToken(id, t, tokenwire.TokenState_Revoked, now))
		}
	}
	return errors.Join(append(errs, ca.saveCAState())...)
}

// DeleteExpiredBootstrapTokens deletes the records whose retention is over, and reports
// each token that expired without being used. It also writes what could not be written when a
// token was used or revoked. The control plane calls it every minute.
func (ca *CA) DeleteExpiredBootstrapTokens(logger *slog.Logger) {
	ca.caLock.Lock()
	defer ca.caLock.Unlock()
	if ca.storage == nil { // on migration, storage can be nil
		return
	}
	now := ca.clock()
	wrote := ca.retryClosedTokens(logger)
	for id, t := range ca.tokens {
		if t.rec.Status == tokenwire.TokenState_Unused && t.expired(now) && !t.expiryLogged {
			t.expiryLogged = true
			logger.Info("bootstrap token expired unused", "token_id", id, "usage", string(t.rec.App))
		}
		if !t.expired(now.Add(-tokenRecordRetention)) {
			continue
		}
		wrote = true
		if err := ca.storage.DeleteBlob(ca.tokenManagerID(), id); err != nil && !errors.Is(err, storage.ErrNotExist) {
			logger.Error("failed to delete an old bootstrap token record", "token_id", id, "error", err)
			continue
		}
		delete(ca.tokens, id)
	}
	if wrote {
		if err := ca.saveCAState(); err != nil {
			logger.Error("failed to save the CA state after writing bootstrap token records", "error", err)
		}
	}
}

// usableToken returns the token presented to enroll commonName, or why it cannot. The
// client is told the same for every such reason. caLock held, storage not nil.
func (ca *CA) usableToken(token []byte, commonName string) (id string, _ *bootstrapToken, _ error) {
	id = BootstrapTokenID(token)
	invalid := func(format string, args ...any) (string, *bootstrapToken, error) {
		return id, nil, refuse(pbca.HandshakeRejectCode_REJECT_TOKEN_INVALID, fmt.Errorf(format, args...))
	}
	t, ok := ca.tokens[id]
	if sum := sha256.Sum256(token); !ok || subtle.ConstantTimeCompare(sum[:], t.rec.TokenSha256[:]) != 1 {
		return invalid("unknown bootstrap token")
	}
	now := ca.clock()
	if !t.open(now) {
		i := t.info(id, now)
		if i.UsedBy != "" {
			return invalid("bootstrap token already used by %q (state %s, expires %s)", i.UsedBy, i.State, i.ExpiresAt.UTC().Format(time.RFC3339))
		}
		return invalid("bootstrap token is %s", i.State)
	}
	if t.rec.Status == tokenwire.TokenState_Unused {
		return id, t, nil
	}
	if commonName != string(t.rec.UsedBy) {
		return invalid("bootstrap token already used by %q", t.rec.UsedBy)
	}
	if t.rec.CertCount >= maxTokenCertificates {
		return invalid("%d certificates were issued with the bootstrap token and none was presented", t.rec.CertCount)
	}
	holds, err := ca.nameHolds(commonName, &t.rec)
	if err != nil {
		return id, nil, err
	}
	if !holds {
		return invalid("the certificate issued with the bootstrap token was revoked or replaced")
	}
	return id, t, nil
}

// nameHolds reports whether the certificate commonName holds is the one rec records.
// caLock held.
func (ca *CA) nameHolds(commonName string, rec *tokenwire.TokenRecord) (bool, error) {
	idx, err := ca.storage.GetCertificateRawIndex(ca.mgrID, commonName)
	if errors.Is(err, storage.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("failed to get certificate index: %w", err)
	}
	if idx.SerialNumber.Serial != rec.CertSerial {
		return false, nil
	}
	// The index decides when the certificate's file cannot be read (a damaged disk): the
	// replacement repairs it.
	der, err := ca.storage.LoadCertificate(ca.mgrID, commonName)
	return err != nil || sha256.Sum256(der) == rec.CertSha256, nil
}

// checkToken is usableToken for the checks before the enrollment. It returns a copy of the
// record.
func (ca *CA) checkToken(token []byte, commonName string) (tokenwire.TokenRecord, error) {
	ca.caLock.Lock()
	defer ca.caLock.Unlock()
	if ca.storage == nil { // on migration, storage can be nil
		return tokenwire.TokenRecord{}, ErrOnMigration
	}
	_, t, err := ca.usableToken(token, commonName)
	if err != nil {
		return tokenwire.TokenRecord{}, err
	}
	return t.rec, nil
}

// noteTokenFailure counts a refused enrollment for the token it presented, if there is one.
func (ca *CA) noteTokenFailure(token []byte, commonName, from string, cause error) {
	ca.caLock.Lock()
	defer ca.caLock.Unlock()
	t, ok := ca.tokens[BootstrapTokenID(token)]
	if !ok {
		return
	}
	t.failures++
	t.lastFailureAt = ca.clock()
	// The name comes from the peer: bounded here, quoted by %q.
	t.lastFailure = truncate(fmt.Sprintf("%q from %s: %v", truncate(commonName, 255), from, cause), 1024)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "..."
}

// enrollWithToken binds token to commonName and issues its certificate, as one step.
func (ca *CA) enrollWithToken(token []byte, commonName string, pubKey any, from string) ([]byte, error) {
	ca.caLock.Lock()
	defer ca.caLock.Unlock()
	if ca.storage == nil { // on migration, storage can be nil
		return nil, ErrOnMigration
	}
	// Again: another connection may have used the token since checkToken.
	id, t, err := ca.usableToken(token, commonName)
	if err != nil {
		return nil, err
	}
	before := t.rec
	var bound *tokenwire.TokenRecord // what the record on disk may have become
	certDER, err := ca.issueCertificate(commonName, pubKey, string(before.App), time.Duration(before.CertValidityNs), issueOptions{
		replace: before.Status == tokenwire.TokenState_Unconfirmed,
		beforeSave: func(serial storage.SerialNumber, certDER []byte) error {
			rec := before
			rec.Status = tokenwire.TokenState_Unconfirmed
			rec.UsedAt = uint64(ca.clock().UnixMilli())
			rec.CertSha256 = sha256.Sum256(certDER)
			rec.CertSerial = serial.Serial
			rec.CertCount++
			if !rec.SetUsedBy([]byte(commonName)) || !rec.SetUsedFrom([]byte(truncate(from, 200))) {
				return refuse(pbca.HandshakeRejectCode_REJECT_BAD_REQUEST, errors.New("the common name is longer than 255 bytes"))
			}
			bound = &rec // also when the write fails: the record on disk is then unknown
			if err := ca.putToken(id, rec); err != nil {
				return err
			}
			t.rec = rec
			return nil
		},
	})
	if err == nil && before.Status == tokenwire.TokenState_Unconfirmed {
		slog.Warn("a bootstrap token enrolled its name again, replacing a certificate that was never presented",
			"token_id", id, "common_name", commonName, "from", from, "previous_from", string(before.UsedFrom), "certificates", t.rec.CertCount)
	}
	if err == nil || bound == nil {
		return certDER, err
	}
	// Nothing was sent. Unless the name holds the new certificate after all (only the CA
	// state could not be saved; the client's next attempt replaces it), put the token back.
	if holds, holdsErr := ca.nameHolds(commonName, bound); holdsErr != nil || holds {
		return nil, errors.Join(err, holdsErr)
	}
	// In memory also when the write fails: no certificate was issued, so the token is as good
	// as before. Its next use writes the record before anything else, so a record on disk that
	// is still bound can only cost the token (at a restart before that), never enroll two names.
	t.rec = before
	if putErr := ca.putToken(id, before); putErr != nil {
		err = errors.Join(err, fmt.Errorf("the bootstrap token can be used again, but its record on disk may name %q, and then the token is refused after a restart of the control plane: %w", commonName, putErr))
	}
	return nil, errors.Join(err, ca.saveCAState())
}

// confirmToken marks the token cert was issued with as spent, now that the certificate was
// presented. In memory also when the write fails (closeToken). caLock held.
func (ca *CA) confirmToken(cert *x509.Certificate) error {
	for id, t := range ca.tokens {
		if t.rec.Status != tokenwire.TokenState_Unconfirmed || string(t.rec.UsedBy) != cert.Subject.CommonName || t.rec.CertSha256 != sha256.Sum256(cert.Raw) {
			continue
		}
		now := ca.clock()
		err := errors.Join(ca.closeToken(id, t, tokenwire.TokenState_Used, now), ca.saveCAState())
		if err != nil {
			return fmt.Errorf("failed to record that bootstrap token %s is spent (usable after a restart: %v): %w", id, t.unsaved && !t.forgotten, err)
		}
		return nil
	}
	return nil
}

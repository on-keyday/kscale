package ca

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/on-keyday/kscale/ca/storage"
	pbca "github.com/on-keyday/kscale/protobuf/proto/ca"
)

func (e *graceEnv) bootstrapInfo(t *testing.T, cn string, token []byte) (*BootstrapInfo, error) {
	t.Helper()
	return BootstrapProtocol(context.Background(), e.cid(t), e.sess, "ed25519", cn, token, "app", e.pin(t))
}

// wantState checks the token's state, over the list too, and returns its description.
func (e *graceEnv) wantState(t *testing.T, token []byte, want BootstrapTokenState) BootstrapTokenInfo {
	t.Helper()
	i, ok := e.ca.BootstrapToken(BootstrapTokenID(token))
	if !ok || i.State != want {
		t.Fatalf("token = %+v (known %v), want state %q", i, ok, want)
	}
	for _, l := range e.ca.ListBootstrapTokens() {
		if l.ID == i.ID && l.State == want {
			return i
		}
	}
	t.Fatalf("token %s is not in the list as %q", i.ID, want)
	return i
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// A refused enrollment leaves the token usable, and says why in the token's description.
// Nothing the CA logs or lists on the way contains the token.
func TestTokenSurvivesRefusedEnrollment(t *testing.T) {
	log := &lockedBuffer{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(log, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(prev)

	e := newGraceEnv(t)
	pin := e.pin(t)
	e.enroll(t, "taken.grace.test", time.Hour)
	token := e.token(t, time.Minute)
	expired := e.token(t, -time.Second)

	wantReject(t, e.bootstrap(t, "tok1.typo.test", token, "app", pin), pbca.HandshakeRejectCode_REJECT_NAME_NOT_ALLOWED, RejectConfig)
	wantReject(t, e.bootstrap(t, "tok1.grace.test", token, "other", pin), pbca.HandshakeRejectCode_REJECT_USAGE_MISMATCH, RejectConfig)
	wantReject(t, e.bootstrap(t, "taken.grace.test", token, "app", pin), pbca.HandshakeRejectCode_REJECT_NAME_IN_USE, RejectConfig)
	i := e.wantState(t, token, BootstrapTokenUnused)
	if i.FailedAttempts != 3 || !strings.Contains(i.LastFailure, `"taken.grace.test" from 192.0.2.1`) || i.LastFailureAt.IsZero() || i.UsedBy != "" {
		t.Fatalf("failures not described: %+v", i)
	}

	boot, err := e.bootstrapInfo(t, "tok1.grace.test", token)
	if err != nil {
		t.Fatalf("the refused attempts spent the token: %v", err)
	}
	if err := e.handshake(boot); err != nil {
		t.Fatal(err)
	}
	i = e.wantState(t, token, BootstrapTokenUsed)
	if i.UsedBy != "tok1.grace.test" || i.UsedAt.IsZero() || i.ConfirmedAt.IsZero() || !strings.HasPrefix(i.UsedFrom, "192.0.2.1") ||
		i.App != "app" || i.CommonNameSuffix != ".grace.test" || i.CertValidity != time.Hour {
		t.Fatalf("use not described: %+v", i)
	}
	wantReject(t, e.bootstrap(t, "tok1.grace.test", token, "app", pin), pbca.HandshakeRejectCode_REJECT_TOKEN_INVALID, RejectCredential)
	wantReject(t, e.bootstrap(t, "tok2.grace.test", expired, "app", pin), pbca.HandshakeRejectCode_REJECT_TOKEN_INVALID, RejectCredential)
	e.wantState(t, expired, BootstrapTokenExpired)
	e.ca.DeleteExpiredBootstrapTokens(slog.Default())
	revoked := e.token(t, time.Minute)
	if _, err := e.ca.RevokeBootstrapToken(BootstrapTokenID(revoked)); err != nil {
		t.Fatal(err)
	}

	out := log.String() + fmt.Sprintf("%+v", e.ca.ListBootstrapTokens())
	for _, tok := range [][]byte{token, expired, revoked} {
		if !strings.Contains(log.String(), BootstrapTokenID(tok)) {
			t.Errorf("the log does not name token %s", BootstrapTokenID(tok))
		}
		for _, secret := range []string{string(tok), fmt.Sprint(tok), fmt.Sprintf("%q", tok), hex.EncodeToString(tok), base64.StdEncoding.EncodeToString(tok), base64.RawURLEncoding.EncodeToString(tok)} {
			if strings.Contains(out, secret) {
				t.Errorf("token %s is in the log or the list", BootstrapTokenID(tok))
			}
		}
	}
}

// A client that never got its certificate, or could not save it, enrolls the same name again
// with the same token. That ends when the certificate is presented.
func TestTokenEnrollsAgainUntilCertificateIsPresented(t *testing.T) {
	e := newGraceEnv(t)
	pin := e.pin(t)
	const cn = "tok3.grace.test"
	token := e.token(t, time.Minute)
	lost, err := e.bootstrapInfo(t, cn, token)
	if err != nil {
		t.Fatal(err)
	}
	if i := e.wantState(t, token, BootstrapTokenUnconfirmed); i.UsedBy != cn || !i.ConfirmedAt.IsZero() {
		t.Fatalf("description: %+v", i)
	}
	if n := e.ca.GetBootstrapTokenCount(); n != 0 {
		t.Fatalf("%d unused tokens, want 0", n)
	}
	// One token, one name.
	wantReject(t, e.bootstrap(t, "tok4.grace.test", token, "app", pin), pbca.HandshakeRejectCode_REJECT_TOKEN_INVALID, RejectCredential)

	e.serveCA(e.restart(t)) // a control plane restart in between changes nothing
	got, err := e.bootstrapInfo(t, cn, token)
	if err != nil {
		t.Fatalf("second enrollment of the same name: %v", err)
	}
	wantReject(t, e.handshake(lost), pbca.HandshakeRejectCode_REJECT_CERT_NOT_CURRENT, RejectCredential)
	if i := e.wantState(t, token, BootstrapTokenUnconfirmed); i.Certificates != 2 {
		t.Fatalf("%d certificates, want 2", i.Certificates)
	} // the refused certificate confirms nothing
	if err := e.handshake(got); err != nil {
		t.Fatal(err)
	}
	e.wantState(t, token, BootstrapTokenUsed)
	wantReject(t, e.bootstrap(t, cn, token, "app", pin), pbca.HandshakeRejectCode_REJECT_TOKEN_INVALID, RejectCredential)
	e.serveCA(e.restart(t))
	e.wantState(t, token, BootstrapTokenUsed)
	wantReject(t, e.bootstrap(t, cn, token, "app", pin), pbca.HandshakeRejectCode_REJECT_TOKEN_INVALID, RejectCredential)
	if err := e.handshake(got); err != nil {
		t.Fatalf("a refused token took the name's certificate: %v", err)
	}
}

func TestTokenCertificatesAreBounded(t *testing.T) {
	e := newGraceEnv(t)
	token := e.token(t, time.Minute)
	for i := range maxTokenCertificates {
		if _, err := e.bootstrapInfo(t, "tok5.grace.test", token); err != nil {
			t.Fatalf("enrollment %d: %v", i, err)
		}
	}
	wantReject(t, e.bootstrap(t, "tok5.grace.test", token, "app", e.pin(t)), pbca.HandshakeRejectCode_REJECT_TOKEN_INVALID, RejectCredential)
}

// Revoking the name's certificate, or enrolling the name with another token, also ends what
// an unconfirmed token can do; so does its expiry.
func TestUnconfirmedTokenEndsWithItsCertificate(t *testing.T) {
	e := newGraceEnv(t)
	pin := e.pin(t)
	const cn = "tok6.grace.test"
	first := e.token(t, time.Minute)
	if _, err := e.bootstrapInfo(t, cn, first); err != nil {
		t.Fatal(err)
	}
	if err := e.ca.RevokeCertificate(cn); err != nil {
		t.Fatal(err)
	}
	wantReject(t, e.bootstrap(t, cn, first, "app", pin), pbca.HandshakeRejectCode_REJECT_TOKEN_INVALID, RejectCredential)
	second := e.token(t, time.Minute)
	if _, err := e.bootstrapInfo(t, cn, second); err != nil {
		t.Fatal(err)
	}
	wantReject(t, e.bootstrap(t, cn, first, "app", pin), pbca.HandshakeRejectCode_REJECT_TOKEN_INVALID, RejectCredential)
	e.skew.Store(int64(2 * time.Minute))
	wantReject(t, e.bootstrap(t, cn, second, "app", pin), pbca.HandshakeRejectCode_REJECT_TOKEN_INVALID, RejectCredential)
}

func TestRevokeBootstrapTokenByID(t *testing.T) {
	e := newGraceEnv(t)
	pin := e.pin(t)
	const cn = "tok7.grace.test"
	unused, unconfirmed, used, expired := e.token(t, time.Minute), e.token(t, time.Minute), e.token(t, time.Minute), e.token(t, -time.Second)
	if n := e.ca.GetBootstrapTokenCount(); n != 3 {
		t.Fatalf("%d unused tokens, want 3", n)
	}
	if _, err := e.bootstrapInfo(t, cn, unconfirmed); err != nil {
		t.Fatal(err)
	}
	usedBoot, err := e.bootstrapInfo(t, "tok8.grace.test", used)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.handshake(usedBoot); err != nil {
		t.Fatal(err)
	}

	if i, err := e.ca.RevokeBootstrapToken(BootstrapTokenID(unused)); err != nil || i.UsedBy != "" || i.RevokedAt.IsZero() {
		t.Fatalf("revoke an unused token: %+v, %v", i, err)
	}
	if i, err := e.ca.RevokeBootstrapToken(BootstrapTokenID(unconfirmed)); err != nil || i.UsedBy != cn {
		t.Fatalf("revoke an unconfirmed token: %+v, %v", i, err)
	}
	for want, id := range map[string]string{
		"already revoked":                   BootstrapTokenID(unused),
		`already used at`:                   BootstrapTokenID(used),
		"already expired":                   BootstrapTokenID(expired),
		`no bootstrap token with id "none"`: "none",
	} {
		if _, err := e.ca.RevokeBootstrapToken(id); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("revoke %s: %v, want %q", id, err, want)
		}
	}
	e.serveCA(e.restart(t))
	e.wantState(t, unused, BootstrapTokenRevoked)
	wantReject(t, e.bootstrap(t, "tok9.grace.test", unused, "app", pin), pbca.HandshakeRejectCode_REJECT_TOKEN_INVALID, RejectCredential)
	wantReject(t, e.bootstrap(t, cn, unconfirmed, "app", pin), pbca.HandshakeRejectCode_REJECT_TOKEN_INVALID, RejectCredential)
}

// A revoke works while the disk does not, until a restart, and says so. Revoking again writes
// what is missing, and so does the periodic cleanup.
func TestRevokeWorksWhenItCannotBeWritten(t *testing.T) {
	e := newGraceEnv(t)
	pin := e.pin(t)
	retried, lost, cleaned := e.token(t, time.Minute), e.token(t, time.Minute), e.token(t, time.Minute)
	st := e.ca.storage
	e.ca.storage = &failingStorage{CertificateStorage: st, updateBlob: errors.New("I/O error"), deleteBlob: errors.New("I/O error")}
	for _, token := range [][]byte{retried, lost, cleaned, retried} { // a retry that fails too stays a failure
		if _, err := e.ca.RevokeBootstrapToken(BootstrapTokenID(token)); err == nil || !strings.Contains(err.Error(), "only until the control plane restarts") {
			t.Fatalf("revoke with a full disk: %v", err)
		}
	}
	e.ca.storage = st
	first := e.wantState(t, retried, BootstrapTokenRevoked)
	e.wantState(t, lost, BootstrapTokenRevoked)
	// The disk works again, so only the revocation refuses them.
	wantReject(t, e.bootstrap(t, "tok19.grace.test", retried, "app", pin), pbca.HandshakeRejectCode_REJECT_TOKEN_INVALID, RejectCredential)
	wantReject(t, e.bootstrap(t, "tok20.grace.test", lost, "app", pin), pbca.HandshakeRejectCode_REJECT_TOKEN_INVALID, RejectCredential)

	e.skew.Store(int64(10 * time.Second))
	if i, err := e.ca.RevokeBootstrapToken(BootstrapTokenID(retried)); err != nil || !i.RevokedAt.Equal(first.RevokedAt) {
		t.Fatalf("revoke again: %+v, %v; want the time of the first, %v", i, err, first.RevokedAt)
	}
	if _, err := e.ca.RevokeBootstrapToken(BootstrapTokenID(retried)); err == nil || !strings.Contains(err.Error(), "already revoked") {
		t.Fatalf("revoke after it was written: %v", err)
	}
	delete(e.ca.tokens, BootstrapTokenID(lost)) // as if the control plane stopped before the cleanup
	e.ca.DeleteExpiredBootstrapTokens(slog.Default())
	e.serveCA(e.restart(t))
	e.wantState(t, retried, BootstrapTokenRevoked)
	e.wantState(t, cleaned, BootstrapTokenRevoked)
	e.wantState(t, lost, BootstrapTokenUnused) // what the error warned of
}

// Where a record can be deleted but not written, as on a full disk, a token that was used or
// revoked stays refused after a restart. The cleanup writes the record once that works.
func TestClosedTokenStaysClosedWhenItCannotBeWritten(t *testing.T) {
	for _, retry := range []bool{false, true} {
		t.Run(fmt.Sprintf("retry=%v", retry), func(t *testing.T) {
			e := newGraceEnv(t)
			const cn = "tok21.grace.test"
			used, revoked := e.token(t, time.Minute), e.token(t, time.Minute)
			boot, err := e.bootstrapInfo(t, cn, used)
			if err != nil {
				t.Fatal(err)
			}
			// The first handshake issues the control plane's own certificate, which has to be saved.
			if err := e.handshake(e.enroll(t, "tok22.grace.test", time.Hour)); err != nil {
				t.Fatal(err)
			}
			st := e.ca.storage
			e.ca.storage = &failingStorage{CertificateStorage: st, updateBlob: errors.New("disk full"), saveBlob: errors.New("disk full")}
			e.ca.caStatePath = filepath.Join(e.storageDir, "missing", "ca_state.dat") // nor can the CA state be saved
			if err := e.handshake(boot); err != nil {
				t.Fatal(err)
			}
			if _, err := e.ca.RevokeBootstrapToken(BootstrapTokenID(revoked)); err == nil || !strings.Contains(err.Error(), "revoked for good") {
				t.Fatalf("revoke with a full disk: %v", err)
			}
			e.ca.DeleteExpiredBootstrapTokens(slog.Default()) // the disk is still full
			e.wantState(t, used, BootstrapTokenUsed)
			e.wantState(t, revoked, BootstrapTokenRevoked)
			e.ca.storage, e.ca.caStatePath = st, e.statePath
			if retry {
				e.ca.DeleteExpiredBootstrapTokens(slog.Default())
			}
			c, err := e.reopen(t)
			if err != nil {
				t.Fatal(err)
			}
			e.serveCA(c)
			if retry {
				e.wantState(t, used, BootstrapTokenUsed)
				e.wantState(t, revoked, BootstrapTokenRevoked)
			} else {
				for _, token := range [][]byte{used, revoked} {
					if i, ok := e.ca.BootstrapToken(BootstrapTokenID(token)); ok {
						t.Fatalf("known after the restart: %+v", i)
					}
				}
			}
			for _, token := range [][]byte{used, revoked} {
				wantReject(t, e.bootstrap(t, cn, token, "app", e.pin(t)), pbca.HandshakeRejectCode_REJECT_TOKEN_INVALID, RejectCredential)
			}
			if err := e.handshake(boot); err != nil {
				t.Fatalf("the certificate enrolled with the token: %v", err)
			}
		})
	}
}

// Only the hash is stored, and an unused token still works after a restart.
func TestUnusedTokenSurvivesRestart(t *testing.T) {
	e := newGraceEnv(t)
	token := e.token(t, time.Minute)
	body, err := e.ca.storage.LoadBlob(e.ca.tokenManagerID(), BootstrapTokenID(token))
	if err != nil || bytes.Contains(body, token) {
		t.Fatalf("record holds the token, or cannot be read: %v", err)
	}
	e.serveCA(e.restart(t))
	e.wantState(t, token, BootstrapTokenUnused)
	if _, err := e.bootstrapInfo(t, "tok10.grace.test", token); err != nil {
		t.Fatal(err)
	}
}

func TestRestoreRevokesOpenTokens(t *testing.T) {
	e := newGraceEnv(t)
	unused, unconfirmed := e.token(t, time.Minute), e.token(t, time.Minute)
	if _, err := e.bootstrapInfo(t, "tok11.grace.test", unconfirmed); err != nil {
		t.Fatal(err)
	}
	if err := e.ca.RevokeBootstrapTokensAfterRestore(); err != nil {
		t.Fatal(err)
	}
	e.serveCA(e.restart(t))
	e.wantState(t, unused, BootstrapTokenRevoked)
	e.wantState(t, unconfirmed, BootstrapTokenRevoked)
}

func TestTokenRecordRetention(t *testing.T) {
	e := newGraceEnv(t)
	token := e.token(t, time.Minute)
	e.skew.Store(int64(tokenRecordRetention))
	e.ca.DeleteExpiredBootstrapTokens(slog.Default())
	e.wantState(t, token, BootstrapTokenExpired)
	e.skew.Store(int64(tokenRecordRetention + 2*time.Minute))
	e.ca.DeleteExpiredBootstrapTokens(slog.Default())
	if l := e.ca.ListBootstrapTokens(); len(l) != 0 {
		t.Fatalf("kept past the retention: %+v", l)
	}
	if n := e.ca.storage.GetBlobCount(e.ca.tokenManagerID()); n != 0 {
		t.Fatalf("%d records left in the storage", n)
	}
	e.restart(t) // the CA state was saved after the delete
}

// Two connections with one token: one name gets in.
func TestTokenConcurrentUse(t *testing.T) {
	e := newGraceEnv(t)
	token := e.token(t, time.Minute)
	pub := parse(t, e.enroll(t, "tok12.grace.test", time.Hour).SelfCert).PublicKey
	errs := make([]error, 8)
	var wg sync.WaitGroup
	for i := range errs {
		wg.Go(func() {
			_, errs[i] = e.ca.enrollWithToken(token, fmt.Sprintf("con%d.grace.test", i), pub, "test")
		})
	}
	wg.Wait()
	ok := 0
	for _, err := range errs {
		if err == nil {
			ok++
		} else if rejectCodeOf(err) != pbca.HandshakeRejectCode_REJECT_TOKEN_INVALID {
			t.Errorf("refused with %v", err)
		}
	}
	if ok != 1 {
		t.Fatalf("%d names enrolled with one token", ok)
	}
}

type failingStorage struct {
	storage.CertificateStorage
	saveCert, updateBlob, saveBlob, deleteBlob error
	// updateBlobLate fails the next UpdateBlob after it has written.
	updateBlobLate, updateCert error
	// updateBlobFrom = n fails the n-th UpdateBlob and every later one.
	updateBlobFrom int
}

func (f *failingStorage) UpdateCertificate(id storage.ManagerID, name string, serial storage.SerialNumber, validity storage.ValidityInfo, der []byte) error {
	if f.updateCert != nil {
		return f.updateCert
	}
	return f.CertificateStorage.UpdateCertificate(id, name, serial, validity, der)
}

func (f *failingStorage) SaveCertificate(id storage.ManagerID, name string, serial storage.SerialNumber, validity storage.ValidityInfo, der []byte) error {
	if f.saveCert != nil {
		return f.saveCert
	}
	return f.CertificateStorage.SaveCertificate(id, name, serial, validity, der)
}

func (f *failingStorage) SaveBlob(id storage.ManagerID, name string, validity storage.ValidityInfo, data []byte) error {
	if f.saveBlob != nil {
		return f.saveBlob
	}
	return f.CertificateStorage.SaveBlob(id, name, validity, data)
}

func (f *failingStorage) DeleteBlob(id storage.ManagerID, name string) error {
	if f.deleteBlob != nil {
		return f.deleteBlob
	}
	return f.CertificateStorage.DeleteBlob(id, name)
}

func (f *failingStorage) UpdateBlob(id storage.ManagerID, name string, validity storage.ValidityInfo, data []byte) error {
	if f.updateBlobFrom > 0 {
		if f.updateBlobFrom--; f.updateBlobFrom == 0 {
			f.updateBlob = errors.New("disk full")
		}
	}
	if f.updateBlob != nil {
		return f.updateBlob
	}
	err := f.CertificateStorage.UpdateBlob(id, name, validity, data)
	if late := f.updateBlobLate; err == nil && late != nil {
		f.updateBlobLate = nil
		return late
	}
	return err
}

// A write that fails issues nothing and leaves the token unused, on disk too.
func TestTokenSurvivesFailedWrite(t *testing.T) {
	for name, fail := range map[string]failingStorage{
		"certificate":                  {saveCert: errors.New("disk full")},
		"record":                       {updateBlob: errors.New("disk full")},
		"record, after it was written": {updateBlobLate: errors.New("I/O error")},
	} {
		t.Run(name, func(t *testing.T) {
			e := newGraceEnv(t)
			token := e.token(t, time.Minute)
			fail.CertificateStorage = e.ca.storage
			e.ca.storage = &fail
			wantReject(t, e.bootstrap(t, "tok13.grace.test", token, "app", e.pin(t)), pbca.HandshakeRejectCode_REJECT_INTERNAL, RejectTemporary)
			e.wantState(t, token, BootstrapTokenUnused)
			e.serveCA(e.restart(t))
			e.wantState(t, token, BootstrapTokenUnused)
			if _, err := e.bootstrapInfo(t, "tok14.grace.test", token); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// The enrollment fails, and then the write that puts the token back does too. No certificate
// was issued, so the token goes on working, as the error says. When the record on disk is
// left bound, a restart before the next use costs the token.
func TestTokenUsableWhenItsRecordCannotBePutBack(t *testing.T) {
	for _, c := range []struct {
		name         string
		fail         failingStorage
		afterRestart BootstrapTokenState
	}{
		{"certificate", failingStorage{saveCert: errors.New("disk full"), updateBlobFrom: 2}, BootstrapTokenUnconfirmed},
		{"record", failingStorage{updateBlob: errors.New("disk full")}, BootstrapTokenUnused},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newGraceEnv(t)
			pin := e.pin(t)
			token := e.token(t, time.Minute)
			st := e.ca.storage
			fail := c.fail
			fail.CertificateStorage = st
			e.ca.storage = &fail
			_, err := e.ca.enrollWithToken(token, "tok17.grace.test", freshPub(t), "test")
			if err == nil || !strings.Contains(err.Error(), "the bootstrap token can be used again") {
				t.Fatalf("enrollment with a failing disk: %v", err)
			}
			e.wantState(t, token, BootstrapTokenUnused)
			e.ca.storage = st

			e.serveCA(e.restart(t))
			e.wantState(t, token, c.afterRestart)
			if c.afterRestart != BootstrapTokenUnused {
				wantReject(t, e.bootstrap(t, "tok17.grace.test", token, "app", pin), pbca.HandshakeRejectCode_REJECT_TOKEN_INVALID, RejectCredential)
				return
			}
			if _, err := e.bootstrapInfo(t, "tok18.grace.test", token); err != nil {
				t.Fatal(err)
			}
		})
	}
	// Without a restart the next use repairs the record.
	e := newGraceEnv(t)
	token := e.token(t, time.Minute)
	st := e.ca.storage
	e.ca.storage = &failingStorage{CertificateStorage: st, saveCert: errors.New("disk full"), updateBlobFrom: 2}
	if _, err := e.ca.enrollWithToken(token, "tok17.grace.test", freshPub(t), "test"); err == nil {
		t.Fatal("enrolled with a failing disk")
	}
	e.ca.storage = st
	if _, err := e.bootstrapInfo(t, "tok18.grace.test", token); err != nil {
		t.Fatal(err)
	}
	e.serveCA(e.restart(t))
	if i := e.wantState(t, token, BootstrapTokenUnconfirmed); i.UsedBy != "tok18.grace.test" {
		t.Fatalf("bound to %q", i.UsedBy)
	}
}

// The same for a token that enrolls its name again: the certificate it issued before and
// the record that names it stay, on disk too.
func TestUnconfirmedTokenSurvivesFailedWrite(t *testing.T) {
	for name, fail := range map[string]failingStorage{
		"certificate":                  {updateCert: errors.New("disk full")},
		"record, after it was written": {updateBlobLate: errors.New("I/O error")},
	} {
		t.Run(name, func(t *testing.T) {
			e := newGraceEnv(t)
			const cn = "tok15.grace.test"
			token := e.token(t, time.Minute)
			if _, err := e.bootstrapInfo(t, cn, token); err != nil {
				t.Fatal(err)
			}
			fail.CertificateStorage = e.ca.storage
			e.ca.storage = &fail
			wantReject(t, e.bootstrap(t, cn, token, "app", e.pin(t)), pbca.HandshakeRejectCode_REJECT_INTERNAL, RejectTemporary)
			e.serveCA(e.restart(t))
			if i := e.wantState(t, token, BootstrapTokenUnconfirmed); i.Certificates != 1 {
				t.Fatalf("%d certificates on record, want 1", i.Certificates)
			}
			boot, err := e.bootstrapInfo(t, cn, token)
			if err != nil {
				t.Fatal(err)
			}
			if err := e.handshake(boot); err != nil {
				t.Fatal(err)
			}
			e.wantState(t, token, BootstrapTokenUsed)
		})
	}
}

// A certificate file that cannot be read any more is replaced by the next enrollment.
func TestUnconfirmedTokenRepairsBrokenCertificateFile(t *testing.T) {
	e := newGraceEnv(t)
	const cn = "tok16.grace.test"
	token := e.token(t, time.Minute)
	if _, err := e.bootstrapInfo(t, cn, token); err != nil {
		t.Fatal(err)
	}
	idx, err := e.ca.storage.GetCertificateRawIndex(e.ca.mgrID, cn)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(filepath.Join(e.storageDir, fmt.Sprintf("file_%d", idx.Pointer.Pointer)), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := e.ca.storage.LoadCertificate(e.ca.mgrID, cn); err == nil {
		t.Fatal("the certificate file is not broken")
	}
	boot, err := e.bootstrapInfo(t, cn, token)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.handshake(boot); err != nil {
		t.Fatal(err)
	}
}

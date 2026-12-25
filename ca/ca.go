package ca

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/on-keyday/kscale/ca/storage"
	"github.com/on-keyday/kscale/ca/storage/index"
	pbca "github.com/on-keyday/kscale/protobuf/proto/ca"
	"github.com/on-keyday/objtrsf/objproto"
)

type CA struct {
	privateKey crypto.Signer
	caCert     *x509.Certificate

	storage   storage.CertificateStorage
	caLock    sync.Mutex
	serialNum *big.Int

	caStatePath   string
	caStateSecret []byte
	mgrID         storage.ManagerID

	// presented is the certificate each name presented last (presented.go). caLock held.
	presented map[string]PresentedCertificate

	// tokens are the bootstrap tokens by id, as in the storage (bootstrap_token.go). caLock held.
	tokens map[string]*bootstrapToken

	// RenewCertExp resolves the validity period a RENEWED certificate gets, from the app
	// (usage) and CommonName of the one being renewed. Returning 0 — or leaving this nil —
	// carries the existing certificate's period forward, which is what renewal always did.
	// Set it after construction; the CA itself holds no policy about who gets how long, so
	// the control plane injects the decision (cmd/controlplane wires it to its cert-exp
	// flags). See updateHandshake.
	RenewCertExp func(app, commonName string) time.Duration

	// ExpiredRenewWindow resolves how long after its NotAfter a certificate of the app
	// (usage) and CommonName may still be RENEWED (the update_cert role, and nothing else).
	// Returning 0 — or leaving this nil — renews only an unexpired certificate, which is
	// what the CA always did. The window is also capped by how long the storage keeps an
	// expired record (storage.DirStorageOptions.ExpiredCertRetention). Set it after
	// construction, as RenewCertExp. See renew_expired.go.
	ExpiredRenewWindow func(app, commonName string) time.Duration

	// NoSelfRenewal reports that a certificate of the app and CommonName may not renew
	// itself (the update_cert role): the control plane replaces it (ReplaceCertificate), so
	// a copy of it that got away is worth nothing after its NotAfter. nil = every one may.
	// Such a certificate is issued with a mark and accepted only with it (no_self_renewal.go).
	// Called with caLock held: it must not call the CA. Set it after construction, as
	// RenewCertExp.
	NoSelfRenewal func(app, commonName string) bool

	// OnIssuance, when not nil, is told of every certificate issued in a handshake (an
	// enrollment or a renewal), and of an attempt that failed on the CA's side, which may
	// have taken effect in part. Not of a refused one, and not of a certificate the control
	// plane issues itself. Called without caLock. Set it after construction, as RenewCertExp.
	OnIssuance func(Issuance)

	// now is the CA's clock; nil means time.Now. Tests set it to put the CA's clock ahead
	// of or behind the client's.
	now func() time.Time

	// guard closes connections admitted with a certificate that is revoked or expires
	// later; nil until NewSessionGuard. See session_guard.go.
	guard atomic.Pointer[SessionGuard]

	// cpIdent is the certificate and key the control plane answers handshakes with;
	// see cp_identity.go.
	cpIdent cpIdentityHolder

	// outcomes counts how the CA's operations ended; see outcome.go.
	outcomes outcomes
}

// Issuance is a certificate asked for in a handshake.
type Issuance struct {
	CommonName string
	// TokenID is the id of the bootstrap token that enrolled the name; "" for a renewal,
	// which the name's own certificate authenticated.
	TokenID string
	From    string // the peer's address
	Err     error  // the failure on the CA's side; nil when the certificate was issued
}

func (ca *CA) noteIssuance(i Issuance) {
	if ca.OnIssuance == nil || (i.Err != nil && rejectCodeOf(i.Err) != pbca.HandshakeRejectCode_REJECT_INTERNAL) {
		return
	}
	ca.OnIssuance(i)
}

func (ca *CA) clock() time.Time {
	if ca.now != nil {
		return ca.now()
	}
	return time.Now()
}

// CertBackdate is how far before the moment of issuance a certificate's NotBefore is set.
// A client checks the certificate it receives against ITS OWN clock (UpdateCertProtocolEx),
// and X.509 times are truncated to whole seconds, so with NotBefore = the CA's "now" a
// client whose clock is behind the CA's by d < 1s rejected a fresh certificate with
// probability ~d, and every time when it is behind by a second or more. Backdating covers a
// client that is behind by up to this much. The NotAfter side is not moved: a certificate is
// still valid for the requested period from the moment it is issued.
const CertBackdate = 5 * time.Minute

func (ca *CA) GetSuffixCommonNames(suffix string) ([]string, error) {
	ca.caLock.Lock()
	defer ca.caLock.Unlock()
	if ca.storage == nil { // on migration, storage can be nil
		return nil, ErrOnMigration
	}
	certIndex := ca.storage.ListCertificates(ca.mgrID)
	certNames := make([]string, 0)
	// The CA's clock, which IssueCertificate also uses to decide that a name's certificate
	// has expired and may be replaced: a name left out here can be enrolled again.
	now := ca.clock()
	for _, idx := range certIndex {
		name := string(idx.Name.Name)
		if !strings.HasSuffix(name, suffix) {
			continue
		}
		// Skip expired certs. The sole caller is the root-issuer's admin-existence gate
		// (cmd/controlplane runRootIssuer): an expired admin cert can no longer complete an
		// mTLS handshake, so counting it as "an admin exists" wedges the root-issuer — it
		// never re-issues a first-admin token, and there is no admin to mint one manually
		// (the short-lived admin-cert-exp deadlock). Treating an expired cert as absent lets
		// the root-issuer self-heal by re-issuing a fresh first-admin token. Revoked certs
		// are already excluded (RevokeCertificate deletes them from storage).
		if time.Unix(int64(idx.Common.NotAfter.Seconds), 0).Before(now) {
			continue
		}
		certNames = append(certNames, name)
	}
	return certNames, nil
}

func (ca *CA) GetCertificateCount() int {
	return ca.storage.GetCertificateCount(ca.mgrID)
}

type CertificateInfo struct {
	CommonName   string
	SerialNumber string
	IssuedAt     time.Time // the certificate's NotBefore, which the CA sets CertBackdate before issuance
	ExpiresAt    time.Time
}

func (ca *CA) ListCertificates() []CertificateInfo {
	ca.caLock.Lock()
	defer ca.caLock.Unlock()
	certInfos := make([]CertificateInfo, 0)
	for _, cert := range ca.storage.ListCertificates(ca.mgrID) {
		certInfos = append(certInfos, CertificateInfo{
			CommonName:   string(cert.Name.Name),
			SerialNumber: big.NewInt(0).SetBytes(cert.SerialNumber.Serial[:]).String(),
			IssuedAt:     time.Unix(int64(cert.Common.NotBefore.Seconds), 0),
			ExpiresAt:    time.Unix(int64(cert.Common.NotAfter.Seconds), 0),
		})
	}
	return certInfos
}

func (ca *CA) ListCommonNames() ([]string, error) {
	ca.caLock.Lock()
	defer ca.caLock.Unlock()
	if ca.storage == nil { // on migration, storage can be nil
		return nil, ErrOnMigration
	}
	certIndex := ca.storage.ListCertificates(ca.mgrID)
	certNames := make([]string, 0, len(certIndex))
	for _, idx := range certIndex {
		certNames = append(certNames, string(idx.Name.Name))
	}
	return certNames, nil
}

func (ca *CA) DumpCAState() ([]byte, error) {
	ca.caLock.Lock()
	defer ca.caLock.Unlock()
	return ca.dumpCAState()
}

func (ca *CA) dumpCAState() ([]byte, error) {
	s := &index.CAState{}
	s.SavedTime = uint64(time.Now().Unix())
	ca.serialNum.FillBytes(s.CurrentSerial[:])
	rawIndex, err := ca.storage.GetKeyPairRawIndex(ca.mgrID, ca.caCert.Subject.CommonName)
	if err != nil {
		return nil, fmt.Errorf("failed to get CA key pair index: %w", err)
	}
	s.Ca = *rawIndex
	s.ManagerID = ca.mgrID
	s.RecordCounter = ca.storage.GetRecordCounter()
	return s.Encode()
}

func (ca *CA) saveCAState() error {
	data, err := ca.dumpCAState()
	if err != nil {
		return fmt.Errorf("failed to dump CA state: %w", err)
	}
	// The CA state save is the one save that tolerates a directory fsync failing after its
	// rename once the state file exists (SaveCAStateEncryptedDataToFile says why): every CA
	// change writes the storage first, so a lost rename leaves at worst the previous state,
	// which newFromCAStateAt catches up. The save that creates the file is strict: without
	// a previous state to fall back to, the control plane would not start again.
	err = storage.SaveCAStateEncryptedDataToFile(ca.caStatePath, data, ca.caStateSecret)
	if err != nil {
		return fmt.Errorf("failed to save CA state to file: %w", err)
	}
	return nil
}

func NewFromCAState(data []byte, c storage.CertificateStorage, caStatePath string, caStateSecret []byte) (*CA, error) {
	return newFromCAStateAt(data, c, caStatePath, caStateSecret, time.Now())
}

func newFromCAStateAt(data []byte, c storage.CertificateStorage, caStatePath string, caStateSecret []byte, now time.Time) (*CA, error) {
	ca := &CA{
		tokens:        make(map[string]*bootstrapToken),
		storage:       c,
		caStatePath:   caStatePath,
		caStateSecret: caStateSecret,
	}
	s := &index.CAState{}
	err := s.DecodeExact(data)
	if err != nil {
		return nil, fmt.Errorf("failed to decode CA state: %w", err)
	}
	// The storage loader hides records whose validity has passed, the CA key pair
	// included, so an expired CA would only show up below as a missing key pair.
	// Say what actually happened. The key pair's bytes stay on disk (only a GC run
	// would delete them, and deleteExpiredCertificatesAt refuses that).
	if caNotAfter := time.Unix(int64(s.Ca.Cert.Common.NotAfter.Seconds), 0); !now.Before(caNotAfter) {
		return nil, fmt.Errorf("%w (not after %s): the storage no longer loads its key pair; every node must re-enroll, or the CA must be rolled over before it expires (docs/ca-rollover.md)", ErrCAExpired, caNotAfter.UTC().Format(time.RFC3339))
	}
	serial := new(big.Int).SetBytes(s.CurrentSerial[:])
	// Every change writes the storage first and the CA state after it, so a crash, or a
	// state save that fails, in between leaves the storage ahead of the state. That is
	// accepted (see checkRecordCounter); the storage being behind is not.
	storageAhead, err := checkRecordCounter(ca.storage.GetRecordCounter(), s.RecordCounter)
	if err != nil {
		return nil, err
	}
	// The next serial must be above every serial the storage has recorded for this CA.
	// The state's serial can be behind it after the crash above, and a serial must not be
	// issued twice (RFC 5280, 4.1.2.2). What a name may authenticate with does not rest on
	// that: checkCertificate compares the certificate, not only its serial.
	serialRaised := false
	if hs, ok := ca.storage.HighestSerial(s.ManagerID); ok {
		if floor := new(big.Int).Add(new(big.Int).SetBytes(hs.Serial[:]), big.NewInt(1)); floor.Cmp(serial) > 0 {
			serial = floor
			serialRaised = true
		}
	}
	rawIndex, err := ca.storage.GetKeyPairRawIndex(s.ManagerID, string(s.Ca.Cert.Name.Name))
	if err != nil {
		return nil, fmt.Errorf("failed to get CA key pair index: %w", err)
	}
	if rawIndex.Cert.Pointer.Pointer != s.Ca.Cert.Pointer.Pointer ||
		subtle.ConstantTimeCompare(
			rawIndex.Cert.CertificateHash.Hash[:],
			s.Ca.Cert.CertificateHash.Hash[:]) != 1 {
		return nil, fmt.Errorf("CA key pair index pointer mismatch")
	}
	priv, cert, err := ca.storage.LoadKeyPair(s.ManagerID, string(s.Ca.Cert.Name.Name))
	if err != nil {
		return nil, fmt.Errorf("failed to load CA key pair: %w", err)
	}
	parsedCert, err := x509.ParseCertificate(cert)
	if err != nil {
		return nil, fmt.Errorf("failed to parse CA certificate: %w", err)
	}
	privKey, err := x509.ParsePKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("failed to parse CA private key: %w", err)
	}
	signer, ok := privKey.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("CA private key is not a crypto.Signer")
	}
	ca.privateKey = signer
	ca.caCert = parsedCert
	ca.serialNum = serial
	ca.mgrID = s.ManagerID
	ca.loadBootstrapTokens()
	if storageAhead || serialRaised {
		slog.Warn("CA state was behind its storage; catching the state up (expected after a crash, a failed CA state save, or a storage write whose index header reached the disk before the write failed)",
			"storage_record_counter", ca.storage.GetRecordCounter(), "state_record_counter", s.RecordCounter,
			"state_serial", new(big.Int).SetBytes(s.CurrentSerial[:]).String(), "next_serial", serial.String())
		if err := ca.saveCAState(); err != nil {
			return nil, fmt.Errorf("failed to save the caught-up CA state: %w", err)
		}
	}
	return ca, nil
}

// checkRecordCounter compares the storage's record counter with the one the CA state was
// saved with, and reports whether the storage is ahead.
//
// Ahead: the state was saved before the storage's last writes. Every CA change writes the
// storage first and saves the state after it, so a crash or a failed save in between leaves
// exactly this. It used to be refused like the opposite case, and nothing could undo it: the
// control plane never started again. The storage's records cannot be made without the
// storage key, so being ahead does not mean they were forged. The caller raises the next
// serial above the storage's and saves the state again.
//
// Behind: the storage holds fewer writes than the state recorded. The index was replaced by
// an older copy (a partial restore, or a rollback that would bring back revoked
// certificates), or writes to it were lost. Refused.
func checkRecordCounter(storageCounter, stateCounter uint64) (ahead bool, err error) {
	if storageCounter < stateCounter {
		return false, fmt.Errorf("CA storage is older than the CA state (storage record counter %d < state record counter %d): "+
			"the storage's index.dat was replaced by an older copy or lost writes (or a storage migration stopped before the state was saved), and loading it could bring back revoked certificates. "+
			"Restore the storage directory and ca_state.dat from the same backup (a state saved at or before the storage's backup is accepted); "+
			"without a usable storage, the CA has to be created again and every node enrolled again",
			storageCounter, stateCounter)
	}
	return storageCounter > stateCounter, nil
}

// DefaultCAValidity is how long a newly created root CA is valid. It was 365 days,
// which with no way to replace the CA meant the whole fleet stopped a year after the
// control plane first started. A CA created before this change keeps its own
// NotAfter; replacing it is the rollover in docs/ca-rollover.md.
const DefaultCAValidity = 10 * 365 * 24 * time.Hour

// ErrCAExpired is returned when the CA would have to sign or prune past its own
// NotAfter.
var ErrCAExpired = errors.New("root CA certificate has expired")

func NewSelfSignedCA(privateKey crypto.Signer, commonName string, certStorage storage.CertificateStorage, caStatePath string, caStateSecret []byte) (*CA, error) {
	return NewSelfSignedCAWithValidity(privateKey, commonName, certStorage, caStatePath, caStateSecret, DefaultCAValidity)
}

// NewSelfSignedCAWithValidity is NewSelfSignedCA with the CA certificate valid for
// validity from now.
func NewSelfSignedCAWithValidity(privateKey crypto.Signer, commonName string, certStorage storage.CertificateStorage, caStatePath string, caStateSecret []byte, validity time.Duration) (*CA, error) {
	return newSelfSignedCAAt(privateKey, commonName, certStorage, caStatePath, caStateSecret, validity, time.Now())
}

// newSelfSignedCAAt creates the CA as of now; tests create one in the past.
func newSelfSignedCAAt(privateKey crypto.Signer, commonName string, certStorage storage.CertificateStorage, caStatePath string, caStateSecret []byte, validity time.Duration, now time.Time) (*CA, error) {
	if validity <= 0 {
		return nil, fmt.Errorf("CA validity must be positive")
	}
	if privateKey == nil {
		return nil, fmt.Errorf("private key must not be nil")
	}
	if commonName == "" {
		return nil, fmt.Errorf("common name must not be empty")
	}
	if certStorage == nil {
		return nil, fmt.Errorf("certificate storage must not be nil")
	}
	if caStatePath == "" {
		return nil, fmt.Errorf("CA state path must not be empty")
	}
	if len(caStateSecret) == 0 {
		return nil, fmt.Errorf("CA state secret must not be nil")
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             now.Add(-CertBackdate),
		NotAfter:              now.Add(validity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		IsCA:                  true,
		MaxPathLenZero:        true,
		BasicConstraintsValid: true,
	}
	certDER, err := x509.CreateCertificate(nil, template, template, privateKey.Public(), privateKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create self-signed CA certificate: %w", err)
	}
	parsed, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, fmt.Errorf("failed to parse self-signed CA certificate: %w", err)
	}
	mgrID, err := storage.MakeRandomManagerID()
	if err != nil {
		return nil, fmt.Errorf("failed to generate manager ID: %w", err)
	}
	ca := &CA{
		privateKey:    privateKey,
		caCert:        parsed,
		serialNum:     big.NewInt(2),
		tokens:        make(map[string]*bootstrapToken),
		storage:       certStorage,
		caStatePath:   caStatePath,
		caStateSecret: caStateSecret,
		mgrID:         mgrID,
	}
	// save CA key pair
	privKey, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal CA private key: %w", err)
	}
	err = certStorage.SaveKeyPair(ca.mgrID, commonName, storage.MustNewSerialNumber(1), storage.ValidityInfo{
		NotBefore: template.NotBefore,
		NotAfter:  template.NotAfter,
	}, privKey, certDER)
	if err != nil {
		return nil, fmt.Errorf("failed to save CA key pair: %w", err)
	}
	err = ca.saveCAState()
	if err != nil {
		return nil, fmt.Errorf("failed to save CA state: %w", err)
	}
	return ca, nil
}

func (ca *CA) CommonName() string {
	return ca.caCert.Subject.CommonName
}

func (ca *CA) CACertificate() []byte {
	return ca.caCert.Raw
}

// CAInfo describes the root CA's own certificate.
type CAInfo struct {
	CommonName   string
	SerialNumber string
	NotBefore    time.Time
	NotAfter     time.Time
	// PublicKeyPin is the pin a bootstrapping client checks this CA against
	// (CAPin): "sha256:<hex>" of the certificate's SubjectPublicKeyInfo.
	PublicKeyPin string
}

// Remaining is how long the CA certificate stays valid after now (negative once it
// has expired).
func (i CAInfo) Remaining(now time.Time) time.Duration {
	return i.NotAfter.Sub(now)
}

// CAInfo returns the validity of the root CA certificate, as parsed from the
// certificate itself.
func (ca *CA) CAInfo() CAInfo {
	return CAInfo{
		CommonName:   ca.caCert.Subject.CommonName,
		SerialNumber: ca.caCert.SerialNumber.String(),
		NotBefore:    ca.caCert.NotBefore,
		NotAfter:     ca.caCert.NotAfter,
		PublicKeyPin: caPinOf(ca.caCert),
	}
}

var ErrOnMigration = fmt.Errorf("certificate storage is on migration")

func (ca *CA) RevokeCertificate(commonName string) error {
	deleted, err := ca.revokeCertificate(commonName)
	ca.outcomes.count(opRevoke, err)
	if deleted {
		// Even when saving the state failed: the index no longer has the name, so no new
		// connection is admitted with it, and the ones already admitted go too.
		ca.notifyRevoked(commonName)
	}
	return err
}

func (ca *CA) revokeCertificate(commonName string) (deleted bool, _ error) {
	ca.caLock.Lock()
	defer ca.caLock.Unlock()
	if ca.storage == nil { // on migration, storage can be nil
		return false, ErrOnMigration
	}
	err := ca.storage.DeleteCertificate(ca.mgrID, commonName)
	if err != nil {
		return false, fmt.Errorf("failed to revoke certificate: %w", err)
	}
	// Cleanup only: with the name's index gone, checkCertificate already rejects every certificate,
	// and IssueCertificate drops a leftover record before the name is enrolled again.
	_ = ca.dropPrevCert(commonName)
	return true, ca.saveCAState()
}

// for saving let's encrypt server certificates
func (ca *CA) SaveOrUpdateKeyPair(mgrID storage.ManagerID, serialNumber index.SerialNumber, commonName string, validityInfo storage.ValidityInfo, privKey crypto.Signer, certDER []byte) error {
	privBytes, err := x509.MarshalPKCS8PrivateKey(privKey)
	if err != nil {
		return fmt.Errorf("failed to marshal private key: %w", err)
	}
	ca.caLock.Lock()
	defer ca.caLock.Unlock()
	if ca.storage == nil { // on migration, storage can be nil
		return ErrOnMigration
	}
	err = ca.storage.SaveKeyPair(mgrID, commonName, serialNumber, validityInfo, privBytes, certDER)
	if errors.Is(err, storage.ErrExist) {
		// An existing pair is replaced. This used to return "failed to save key pair" even
		// when the update succeeded, without saving the CA state after the write.
		err = ca.storage.UpdateKeyPair(mgrID, commonName, serialNumber, validityInfo, privBytes, certDER)
		if err != nil {
			return errors.Join(fmt.Errorf("failed to update key pair: %w", err), ca.saveCAState())
		}
	} else if err != nil {
		return errors.Join(fmt.Errorf("failed to save key pair: %w", err), ca.saveCAState())
	}
	return ca.saveCAState()
}

// for let's encrypt account keys
func (ca *CA) SavePrivateKey(mgrID storage.ManagerID, commonName string, validity storage.ValidityInfo, privKey crypto.PrivateKey) error {
	privBytes, err := x509.MarshalPKCS8PrivateKey(privKey)
	if err != nil {
		return fmt.Errorf("failed to marshal private key: %w", err)
	}
	ca.caLock.Lock()
	defer ca.caLock.Unlock()
	if ca.storage == nil { // on migration, storage can be nil
		return ErrOnMigration
	}
	err = ca.storage.SavePrivateKey(mgrID, commonName, validity, privBytes)
	if err != nil {
		return fmt.Errorf("failed to save private key: %w", err)
	}
	return ca.saveCAState()
}

func (ca *CA) LoadPrivateKey(mgrID storage.ManagerID, commonName string) (crypto.Signer, error) {
	ca.caLock.Lock()
	defer ca.caLock.Unlock()
	if ca.storage == nil { // on migration, storage can be nil
		return nil, ErrOnMigration
	}
	privKey, err := ca.storage.LoadPrivateKey(mgrID, commonName)
	if err != nil {
		return nil, fmt.Errorf("failed to load private key: %w", err)
	}
	// parse private key
	signer, err := x509.ParsePKCS8PrivateKey(privKey)
	if err != nil {
		return nil, fmt.Errorf("failed to parse private key: %w", err)
	}
	s, ok := signer.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("private key is not a crypto.Signer")
	}
	return s, nil
}

func (ca *CA) ListKeyPairs(mgrID storage.ManagerID) []index.KeyPairIndex {
	ca.caLock.Lock()
	defer ca.caLock.Unlock()
	return ca.storage.ListKeyPairs(mgrID)
}

func (ca *CA) DeleteKeyPair(mgrID storage.ManagerID, commonName string) error {
	ca.caLock.Lock()
	defer ca.caLock.Unlock()
	if ca.storage == nil { // on migration, storage can be nil
		return ErrOnMigration
	}
	err := ca.storage.DeleteKeyPair(mgrID, commonName)
	if err != nil {
		return fmt.Errorf("failed to delete key pair: %w", err)
	}
	return ca.saveCAState()
}

func (ca *CA) DeletePrivateKey(mgrID storage.ManagerID, commonName string) error {
	ca.caLock.Lock()
	defer ca.caLock.Unlock()
	if ca.storage == nil { // on migration, storage can be nil
		return ErrOnMigration
	}
	err := ca.storage.DeletePrivateKey(mgrID, commonName)
	if err != nil {
		return fmt.Errorf("failed to delete private key: %w", err)
	}
	return ca.saveCAState()
}

func (ca *CA) DeleteBlob(mgrID storage.ManagerID, name string) error {
	ca.caLock.Lock()
	defer ca.caLock.Unlock()
	if ca.storage == nil { // on migration, storage can be nil
		return ErrOnMigration
	}
	err := ca.storage.DeleteBlob(mgrID, name)
	if err != nil {
		return fmt.Errorf("failed to delete blob: %w", err)
	}
	return ca.saveCAState()
}

func (ca *CA) DeleteCertificate(mgrID storage.ManagerID, commonName string) error {
	deleted, err := ca.deleteCertificate(mgrID, commonName)
	if mgrID == ca.mgrID { // as in RevokeCertificate
		ca.outcomes.count(opRevoke, err)
		if deleted {
			ca.notifyRevoked(commonName)
		}
	}
	return err
}

func (ca *CA) deleteCertificate(mgrID storage.ManagerID, commonName string) (deleted bool, _ error) {
	ca.caLock.Lock()
	defer ca.caLock.Unlock()
	if ca.storage == nil { // on migration, storage can be nil
		return false, ErrOnMigration
	}
	err := ca.storage.DeleteCertificate(mgrID, commonName)
	if err != nil {
		return false, fmt.Errorf("failed to delete certificate: %w", err)
	}
	if mgrID == ca.mgrID {
		_ = ca.dropPrevCert(commonName) // cleanup only, as in RevokeCertificate
	}
	return true, ca.saveCAState()
}

func (ca *CA) LoadKeyPair(mgrID storage.ManagerID, commonName string) (crypto.Signer, []byte, error) {
	ca.caLock.Lock()
	defer ca.caLock.Unlock()
	if ca.storage == nil { // on migration, storage can be nil
		return nil, nil, ErrOnMigration
	}
	privKey, certDER, err := ca.storage.LoadKeyPair(mgrID, commonName)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to load key pair: %w", err)
	}
	// parse private key
	signer, err := x509.ParsePKCS8PrivateKey(privKey)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to parse private key: %w", err)
	}
	s, ok := signer.(crypto.Signer)
	if !ok {
		return nil, nil, fmt.Errorf("private key is not a crypto.Signer")
	}
	return s, certDER, nil
}

func (ca *CA) SaveBlob(mgrID storage.ManagerID, name string, validity storage.ValidityInfo, data []byte) error {
	ca.caLock.Lock()
	defer ca.caLock.Unlock()
	if ca.storage == nil { // on migration, storage can be nil
		return ErrOnMigration
	}
	err := ca.storage.SaveBlob(mgrID, name, validity, data)
	if err != nil {
		return fmt.Errorf("failed to save blob: %w", err)
	}
	return ca.saveCAState()
}

func (ca *CA) UpdateBlob(mgrID storage.ManagerID, name string, validity storage.ValidityInfo, data []byte) error {
	ca.caLock.Lock()
	defer ca.caLock.Unlock()
	if ca.storage == nil { // on migration, storage can be nil
		return ErrOnMigration
	}
	err := ca.storage.UpdateBlob(mgrID, name, validity, data)
	if err != nil {
		return fmt.Errorf("failed to save blob: %w", err)
	}
	return ca.saveCAState()
}

func (ca *CA) LoadBlob(mgrID storage.ManagerID, name string) ([]byte, error) {
	ca.caLock.Lock()
	defer ca.caLock.Unlock()
	if ca.storage == nil { // on migration, storage can be nil
		return nil, ErrOnMigration
	}
	return ca.storage.LoadBlob(mgrID, name)
}

func (ca *CA) makeCertificateTemplate(commonName string, pubKey any, appName string, expires time.Duration) (*x509.Certificate, error) {
	if commonName == "" {
		return nil, fmt.Errorf("common name must not be empty")
	}
	if pubKey == nil {
		return nil, fmt.Errorf("public key must not be nil")
	}
	if appName == "" {
		return nil, fmt.Errorf("app name must not be empty")
	}
	if commonName == ControlPlaneCommonName {
		return nil, refuse(pbca.HandshakeRejectCode_REJECT_NAME_NOT_ALLOWED, fmt.Errorf("%w: %q", ErrControlPlaneCommonNameReserved, commonName))
	}
	// Storage used to refuse a zero period as NotBefore == NotAfter; with NotBefore
	// backdated it would accept one and the certificate would be born expired.
	if expires <= 0 {
		return nil, fmt.Errorf("certificate validity period must be positive, got %v", expires)
	}
	now := ca.clock()
	notAfter, err := ca.clampNotAfter(now, now.Add(expires))
	if err != nil {
		return nil, err
	}
	// The serial is used up here, whatever happens to the certificate: a write that fails
	// part way can still leave a record with it in the storage, so it is never handed out
	// again. (The template used to share ca.serialNum's *big.Int, so the serial returned
	// after the increment was the next one.)
	serial := new(big.Int).Set(ca.serialNum)
	units := []string{appName}
	if ca.noSelfRenewal(appName, commonName) {
		units = append(units, noSelfRenewalMark)
	}
	ca.serialNum.Add(ca.serialNum, big.NewInt(1))
	return &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:         commonName,
			OrganizationalUnit: units,
		},
		NotBefore:   now.Add(-CertBackdate),
		NotAfter:    notAfter,
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, nil
}

// clampNotAfter keeps a certificate the CA issues at now from outliving the CA
// certificate. x509.Verify checks the validity of every certificate in the chain, so
// a leaf is unusable past the CA's NotAfter whatever its own NotAfter says; issuing
// it longer only hides the real expiry. Fails once the CA itself has expired.
func (ca *CA) clampNotAfter(now, notAfter time.Time) (time.Time, error) {
	caNotAfter := ca.caCert.NotAfter
	if !now.Before(caNotAfter) {
		return time.Time{}, fmt.Errorf("%w (not after %s)", ErrCAExpired, caNotAfter.UTC().Format(time.RFC3339))
	}
	if notAfter.After(caNotAfter) {
		return caNotAfter, nil
	}
	return notAfter, nil
}

// UpdateCertificate replaces commonName's certificate with a new one for pubKey. The
// certificate the name held until now stops being accepted at once; the renewal handshake
// uses renewCertificate instead, which keeps the certificate that asked for the renewal
// usable until the new one is presented.
func (ca *CA) UpdateCertificate(commonName string, pubKey any, appName string, expires time.Duration) ([]byte, *big.Int, error) {
	certDER, serial, err := ca.renewCertificate(commonName, pubKey, appName, expires, nil)
	ca.outcomes.count(opIssue, err)
	return certDER, serial, err
}

// renewCertificate is UpdateCertificate for a renewal authenticated by the certificate
// presented. When presented is not nil, it is recorded as commonName's previous
// certificate before the index moves to the new one (see renew_grace.go), so a client that
// never stores the new certificate can still authenticate with the one it has.
func (ca *CA) renewCertificate(commonName string, pubKey any, appName string, expires time.Duration, presented *x509.Certificate) ([]byte, *big.Int, error) {
	// Resolved before taking caLock: it calls the control plane's hook.
	window, err := ca.expiredRenewWindow(appName, commonName)
	if err != nil {
		return nil, nil, err
	}
	ca.caLock.Lock()
	defer ca.caLock.Unlock()
	if ca.storage == nil { // on migration, storage can be nil
		return nil, nil, ErrOnMigration
	}
	// The handshake checked presented, then waited for the client's request (up to
	// its 30s deadline) without caLock. Check again: a revoke and re-enrollment of the name in
	// between gave it another certificate, and the write below would replace that certificate with
	// one for the key of the certificate it replaced.
	if presented != nil {
		if err := ca.checkCertificateLocked(presented); err != nil {
			return nil, nil, fmt.Errorf("certificate replaced during the renewal: %w", err)
		}
	}
	template, err := ca.makeCertificateTemplate(commonName, pubKey, appName, expires)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to make certificate template: %w", err)
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, ca.caCert, pubKey, ca.privateKey)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create updated certificate for %s: %w", commonName, err)
	}
	serial, err := storage.SerialNumberFromBigInt(template.SerialNumber)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to get serial number: %w", err)
	}
	// Written before the index moves: if the index update below fails, the record names
	// the certificate the index still holds (or a name that no longer exists), which changes
	// nothing.
	if presented != nil {
		err = ca.putPrevCert(commonName, presented, window)
	} else {
		err = ca.dropPrevCert(commonName)
	}
	if err != nil {
		return nil, nil, errors.Join(fmt.Errorf("failed to update previous certificate: %w", err), ca.saveCAState())
	}
	err = ca.storage.UpdateCertificate(ca.mgrID, commonName, serial, storage.ValidityInfo{
		NotBefore: template.NotBefore,
		NotAfter:  template.NotAfter,
	}, certDER)
	if err != nil {
		// The record above was written; the saved state must match storage's counter.
		return nil, nil, errors.Join(fmt.Errorf("failed to update certificate: %w", err), ca.saveCAState())
	}
	return certDER, template.SerialNumber, ca.saveCAState()
}

func (ca *CA) IssueCertificate(commonName string, pubKey any, appName string, expires time.Duration) ([]byte, error) {
	certDER, err := ca.issueNew(commonName, pubKey, appName, expires)
	ca.outcomes.count(opIssue, err)
	return certDER, err
}

// issueNew is IssueCertificate, not counted.
func (ca *CA) issueNew(commonName string, pubKey any, appName string, expires time.Duration) ([]byte, error) {
	ca.caLock.Lock()
	defer ca.caLock.Unlock()
	if ca.storage == nil { // on migration, storage can be nil
		return nil, ErrOnMigration
	}
	return ca.issueCertificate(commonName, pubKey, appName, expires, issueOptions{})
}

type issueOptions struct {
	// replace the unexpired certificate the name holds, instead of refusing.
	replace bool
	// beforeSave, when not nil, runs once nothing but a failed write can stop the
	// certificate from being issued, and before anything is written. An error stops it.
	beforeSave func(serial storage.SerialNumber, certDER []byte) error
}

// issueCertificate is IssueCertificate with caLock held and storage not nil. Every return
// after beforeSave has saved the CA state.
func (ca *CA) issueCertificate(commonName string, pubKey any, appName string, expires time.Duration, opts issueOptions) ([]byte, error) {
	template, err := ca.makeCertificateTemplate(commonName, pubKey, appName, expires)
	if err != nil {
		return nil, fmt.Errorf("failed to make certificate template: %w", err)
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, ca.caCert, pubKey, ca.privateKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create certificate for %s: %w", commonName, err)
	}
	serial, err := storage.SerialNumberFromBigInt(template.SerialNumber)
	if err != nil {
		return nil, fmt.Errorf("failed to get serial number: %w", err)
	}
	// A fresh enrollment starts without a previous certificate. One can be left behind when the
	// name's certificate was removed without it (expiry, a failed cleanup on revoke); it
	// names a certificate of an earlier holder and must not authenticate against this one. When
	// the name still holds an unexpired certificate, it is refused here, and its record left
	// alone.
	//
	// A name whose certificate has expired takes the new certificate in place of the old
	// one. The storage keeps an expired record for a while (so an expired certificate can
	// be renewed, see renew_expired.go); without the replacement, enrolling the name again
	// would be refused until the record is pruned.
	validity := storage.ValidityInfo{NotBefore: template.NotBefore, NotAfter: template.NotAfter}
	idx, err := ca.storage.GetCertificateRawIndex(ca.mgrID, commonName)
	replace := err == nil && (opts.replace || ca.clock().After(time.Unix(int64(idx.Common.NotAfter.Seconds), 0)))
	if err == nil && !replace {
		return nil, refuse(pbca.HandshakeRejectCode_REJECT_NAME_IN_USE, fmt.Errorf("%w: %q holds an unexpired certificate", storage.ErrExist, commonName))
	}
	if opts.beforeSave != nil {
		if err := opts.beforeSave(serial, certDER); err != nil {
			return nil, errors.Join(err, ca.saveCAState())
		}
	}
	if errors.Is(err, storage.ErrNotExist) || replace {
		if err := ca.dropPrevCert(commonName); err != nil {
			return nil, errors.Join(fmt.Errorf("failed to drop stale previous certificate: %w", err), ca.saveCAState())
		}
	}
	if replace {
		err = ca.storage.UpdateCertificate(ca.mgrID, commonName, serial, validity, certDER)
	} else {
		err = ca.storage.SaveCertificate(ca.mgrID, commonName, serial, validity, certDER)
	}
	if err != nil {
		// The writes above may have changed the storage; the saved state must match its counter.
		return nil, errors.Join(fmt.Errorf("failed to save issued certificate: %w", err), ca.saveCAState())
	}
	if err := ca.saveCAState(); err != nil {
		return nil, fmt.Errorf("failed to save CA state: %w", err)
	}
	return certDER, nil
}

func (ca *CA) VerifyCertificate(certDER []byte, app string, validateApp func(certApp, candidateApp string) error) (*x509.Certificate, error) {
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, refuse(pbca.HandshakeRejectCode_REJECT_BAD_REQUEST, fmt.Errorf("failed to parse certificate: %w", err))
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.caCert)
	now := ca.clock()
	opts := x509.VerifyOptions{
		Roots:       roots,
		CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{
			x509.ExtKeyUsageClientAuth,
		},
	}
	if _, err := cert.Verify(opts); err != nil {
		return nil, ca.chainRefusal(cert, now, fmt.Errorf("failed to verify certificate: %w", err))
	}
	certApp, _, err := ca.certApp(cert)
	if err != nil {
		return nil, err
	}
	if err := validateApp(certApp, app); err != nil {
		return nil, refuse(pbca.HandshakeRejectCode_REJECT_USAGE_MISMATCH, fmt.Errorf("failed to validate certificate organization: %w", err))
	}
	if err := ca.checkCertificate(cert); err != nil {
		return nil, err
	}
	return cert, nil
}

func (ca *CA) DeleteExpiredCertificates(logger *slog.Logger) error {
	return ca.deleteExpiredCertificatesAt(logger, time.Now())
}

func (ca *CA) deleteExpiredCertificatesAt(logger *slog.Logger, now time.Time) error {
	// The CA's own key pair is in the same storage, with the CA certificate's
	// validity. Pruning past that NotAfter would revoke the key pair's record and
	// remove its file, losing the CA key for good. Refuse instead. (After a restart
	// the storage loader hides the expired record and the CP does not start, see
	// newFromCAStateAt, but the key's bytes are still on disk.)
	if !now.Before(ca.caCert.NotAfter) {
		err := fmt.Errorf("%w: not pruning, the CA key pair is stored with the same validity", ErrCAExpired)
		logger.Error("refusing to prune expired certificates", "error", err, "ca_not_after", ca.caCert.NotAfter)
		return err
	}
	ca.caLock.Lock()
	defer ca.caLock.Unlock()
	if ca.storage == nil { // on migration, storage can be nil
		return ErrOnMigration
	}
	err := ca.storage.DeleteExpired(now)
	if err != nil {
		logger.Error("failed to delete expired certificates", "error", err)
		return err
	}
	ca.prunePresented()
	return ca.saveCAState()
}

// sendCASignedResponse answers a bootstrap with the CA certificate and a signature by the
// CA key over signed. A bootstrapping client has no anchor yet: it takes the certificate
// presented here as its CA (after checking its pin), so this answer has to be the CA's.
// Every other handshake is answered by sendControlPlaneResponse.
func (ca *CA) sendCASignedResponse(logger *slog.Logger, role string, signed []byte, conn objproto.Connection) error {
	signature, err := crypto.SignMessage(ca.privateKey, rand.Reader, signed, crypto.Hash(0))
	if err != nil {
		logger.Error("failed to sign bootstrap response", "error", err)
		return err
	}
	resp := &pbca.HandshakeResponse{
		Role:       role,
		X509:       ca.CACertificate(),
		Sig:        signature,
		SelfSigned: true,
	}
	if _, _, err := conn.SendMessage(mustEncodeProto(resp)); err != nil {
		logger.Error("failed to send CA certificate", "error", err)
		return &connectionError{err}
	}
	return nil
}

// sendControlPlaneResponse answers a certificate-based handshake with the CP leaf and its
// signature over signed (the transcript followed by the app name). See cp_identity.go.
func (ca *CA) sendControlPlaneResponse(logger *slog.Logger, role string, signed []byte, conn objproto.Connection) error {
	id, err := ca.controlPlaneIdentity(logger)
	if err != nil {
		logger.Error("failed to get the control plane certificate", "error", err)
		return err
	}
	resp := &pbca.HandshakeResponse{
		Role: role,
		X509: id.cert.Raw,
		Sig:  ed25519.Sign(id.key, signed),
	}
	if _, _, err := conn.SendMessage(mustEncodeProto(resp)); err != nil {
		logger.Error("failed to send control plane certificate", "error", err)
		return &connectionError{err}
	}
	return nil
}

func (ca *CA) bootStrapHandshake(
	logger *slog.Logger, active objproto.Connection,
	req *pbca.HandshakeRequest, validateCommonName func(cn string) error) (commonName string, err error) {
	token := req.Token
	app := req.App
	commonName = req.CommonName
	logger = logger.With("token_id", BootstrapTokenID(token))
	from := active.ConnectionID().Addr.String()
	defer func() {
		if err != nil {
			ca.noteTokenFailure(token, req.CommonName, from, err)
		}
	}()
	// A failed check leaves the token as it is; enrollWithToken uses it (bootstrap_token.go).
	info, err := ca.checkToken(token, commonName)
	if err != nil {
		logger.Error("bootstrap token refused", "remote", active.ConnectionID(), "error", err)
		return "", err
	}
	logger.Info("valid bootstrap token received", "remote", active.ConnectionID())
	usage, suffix := string(info.App), string(info.CnSuffix)
	pkeyKind := req.PubkeyKind
	if pkeyKind == "" {
		logger.Error("invalid pubkey_kind in bootstrap object")
		return "", refuse(pbca.HandshakeRejectCode_REJECT_BAD_REQUEST, fmt.Errorf("invalid pubkey_kind in bootstrap object"))
	}
	pubKeyBytes := req.Pubkey
	if len(pubKeyBytes) == 0 {
		logger.Error("invalid pubkey in bootstrap object")
		return "", refuse(pbca.HandshakeRejectCode_REJECT_BAD_REQUEST, fmt.Errorf("invalid pubkey in bootstrap object"))
	}
	if commonName == "" {
		logger.Error("invalid common_name in bootstrap object")
		return "", refuse(pbca.HandshakeRejectCode_REJECT_BAD_REQUEST, fmt.Errorf("invalid common_name in bootstrap object"))
	}
	if !strings.HasSuffix(commonName, suffix) || commonName == suffix {
		logger.Error("common name suffix mismatch", "expected_suffix", suffix, "got", commonName)
		return "", refuse(pbca.HandshakeRejectCode_REJECT_NAME_NOT_ALLOWED, fmt.Errorf("common name suffix mismatch: expected %s, got %s", suffix, commonName))
	}
	sign := req.Sig
	if len(sign) == 0 {
		logger.Error("invalid signature in bootstrap object")
		return "", refuse(pbca.HandshakeRejectCode_REJECT_BAD_REQUEST, fmt.Errorf("invalid signature in bootstrap object"))
	}
	if usage != app {
		logger.Error("bootstrap token usage mismatch", "expected", usage, "got", app)
		return "", refuse(pbca.HandshakeRejectCode_REJECT_USAGE_MISMATCH, fmt.Errorf("bootstrap token usage mismatch: expected %s, got %s", usage, app))
	}
	transcript := active.GetTranscript()
	signed := concatBootStrap(pubKeyBytes, commonName, token, usage, transcript)
	pubKey, err := decodeClientKey(pkeyKind, pubKeyBytes)
	if err != nil {
		logger.Error("invalid public key in bootstrap object", "kind", pkeyKind, "error", err)
		return "", refuse(pbca.HandshakeRejectCode_REJECT_BAD_REQUEST, fmt.Errorf("invalid public key in bootstrap object: %w", err))
	}
	if err := verifyClientSignature(pubKey, signed, sign); err != nil {
		logger.Error("failed to verify bootstrap signature", "error", err)
		return "", refuse(pbca.HandshakeRejectCode_REJECT_BAD_REQUEST, fmt.Errorf("failed to verify bootstrap signature: %w", err))
	}
	if err := validateCommonName(commonName); err != nil {
		logger.Error("common name validation failed", "error", err)
		return "", refuse(pbca.HandshakeRejectCode_REJECT_NAME_NOT_ALLOWED, fmt.Errorf("common name validation failed: %w", err))
	}
	certDER, err := ca.enrollWithToken(token, commonName, pubKey, from)
	ca.noteIssuance(Issuance{CommonName: commonName, TokenID: BootstrapTokenID(token), From: from, Err: err})
	if err != nil {
		logger.Error("failed to issue certificate", "error", err)
		return "", err
	}
	bootSignature := concatBootStrap(certDER, commonName, token, app, transcript)
	err = ca.sendCASignedResponse(logger, "bootstrap", bootSignature, active)
	if err != nil {
		return "", err
	}
	cert := &pbca.Certificate{X509: certDER}
	if _, _, err := active.SendMessage(mustEncodeProto(cert)); err != nil {
		logger.Error("failed to send issued certificate", "error", err)
		return "", &connectionError{err}
	}
	logger.Info("bootstrap handshake completed", "remote", active.ConnectionID(), "common_name", commonName)
	return commonName, nil
}

func (ca *CA) updateHandshake(ctx context.Context, logger *slog.Logger, active objproto.Connection, commonName, app string, oldCertBytes []byte, oldCert *x509.Certificate) error {
	newCertMsg, err := active.ReceiveMessageContext(ctx)
	if err != nil {
		logger.Error("failed to receive updated certificate message", "error", err)
		return &connectionError{err}
	}
	req := &pbca.UpdateCertRequest{}
	if err := req.Decode(newCertMsg.Data); err != nil {
		logger.Error("failed to decode updated certificate message", "error", err)
		return refuse(pbca.HandshakeRejectCode_REJECT_BAD_REQUEST, err)
	}
	pubKeyKind := req.PubkeyKind
	if pubKeyKind == "" {
		logger.Error("invalid pubkey_kind in updated certificate message")
		return refuse(pbca.HandshakeRejectCode_REJECT_BAD_REQUEST, fmt.Errorf("invalid pubkey_kind in updated certificate message"))
	}
	pubKeyBytes := req.Pubkey
	if len(pubKeyBytes) == 0 {
		logger.Error("invalid pubkey in updated certificate message")
		return refuse(pbca.HandshakeRejectCode_REJECT_BAD_REQUEST, fmt.Errorf("invalid pubkey in updated certificate message"))
	}
	sig := req.Sig
	if len(sig) == 0 {
		logger.Error("invalid signature in updated certificate message")
		return refuse(pbca.HandshakeRejectCode_REJECT_BAD_REQUEST, fmt.Errorf("invalid signature in updated certificate message"))
	}
	transcript := active.GetTranscript()
	signed := concatUpdateCert(oldCertBytes, pubKeyBytes, commonName, app, transcript)
	pubKey, err := decodeClientKey(pubKeyKind, pubKeyBytes)
	if err != nil {
		logger.Error("invalid public key in updated certificate message", "kind", pubKeyKind, "error", err)
		return refuse(pbca.HandshakeRejectCode_REJECT_BAD_REQUEST, fmt.Errorf("invalid public key in updated certificate message: %w", err))
	}
	if err := verifyClientSignature(pubKey, signed, sig); err != nil {
		logger.Error("failed to verify updated certificate signature", "error", err)
		return refuse(pbca.HandshakeRejectCode_REJECT_BAD_REQUEST, fmt.Errorf("failed to verify updated certificate signature: %w", err))
	}
	// Renewal used to ALWAYS carry the old certificate's period forward, which froze the
	// issued lifetime at enrollment time: raising it meant re-enrolling every node (discard
	// its saved cert, mint a fresh token, hope nothing goes wrong while the fleet is out).
	// RenewCertExp lets the control plane state what a renewed cert should get; 0 (or an
	// unset hook) keeps the old period, so this is a no-op unless the CP configures it.
	// NotBefore is backdated by CertBackdate, so the span includes it; take it back out or
	// every renewal would lengthen the period by CertBackdate. (A certificate issued before
	// the backdate existed loses CertBackdate once, then stays put.)
	expiresPeriod := oldCert.NotAfter.Sub(oldCert.NotBefore)
	if expiresPeriod > CertBackdate {
		expiresPeriod -= CertBackdate
	}
	if ca.RenewCertExp != nil {
		if d := ca.RenewCertExp(app, commonName); d > 0 && d != expiresPeriod {
			logger.Info("renewal period changed by policy", "common_name", commonName,
				"old", expiresPeriod.String(), "new", d.String())
			expiresPeriod = d
		}
	}
	updatedCertDER, serial, err := ca.renewCertificate(commonName, pubKey, app, expiresPeriod, oldCert)
	ca.noteIssuance(Issuance{CommonName: commonName, From: active.ConnectionID().Addr.String(), Err: err})
	if err != nil {
		logger.Error("failed to update certificate", "error", err)
		return err
	}
	cert := &pbca.Certificate{X509: updatedCertDER}
	if _, _, err := active.SendMessage(mustEncodeProto(cert)); err != nil {
		logger.Error("failed to send updated certificate", "error", err)
		return &connectionError{err}
	}
	logger.Info("update certificate handshake completed", "remote", active.ConnectionID(), "common_name", commonName, "serial_number", serial.String())
	return nil
}

func EqualAppName(certApp, candidateApp string) error {
	if certApp != candidateApp {
		return fmt.Errorf("certificate app name mismatch: expected %s, got %s", candidateApp, certApp)
	}
	return nil
}

type HandshakeResult struct {
	CommonName string
	App        string
	// AdditionalData carries the original HandshakeRequest from the peer.
	// Set for bootstrap role; otherwise the cert-bearing fields will be
	// populated and pubkey/token fields empty.
	AdditionalData *pbca.HandshakeRequest
	// Certificate is the verified certificate the peer authenticated with; nil for the
	// bootstrap role. SessionGuard.Track takes it.
	Certificate *x509.Certificate
}

// OneShot reports whether the connection's purpose ended with the handshake: a
// bootstrap enrollment or a cert renewal got its certificate and has nothing more
// to serve, so the server closes it instead of keeping a peer (pings, liveness) for
// a client that has already let go.
func (r *HandshakeResult) OneShot() bool {
	return r.App == "bootstrap" || r.App == "update_cert"
}

func (ca *CA) CAHandshake(ctx context.Context, logger *slog.Logger, active objproto.Connection, role string, validateApp func(certApp, candidateApp string) error, validateCommonName func(cn string) error) (_ *HandshakeResult, err error) {
	op := opConnect
	defer func() { ca.outcomes.count(op, err) }()
	timeout, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	ctx = timeout
	firstMsg, err := active.ReceiveMessageContext(ctx)
	if err != nil {
		logger.Error("failed to receive message", "error", err)
		return nil, &connectionError{err}
	}
	req := &pbca.HandshakeRequest{}
	// From here on an error is answered with a refusal (reject.go), in the message the
	// client waits for next: the handshake response, or once that was sent the certificate.
	answer := rejectInResponse
	defer func() {
		bootstrap := req.Role == "bootstrap"
		if err != nil {
			ca.sendReject(logger, active, answer, bootstrap, err)
		}
		if bootstrap {
			active.Close()
			logger.Info("closed bootstrap connection", "remote", active.ConnectionID())
		}
	}()
	if err := req.Decode(firstMsg.Data); err != nil {
		logger.Error("failed to decode peer message", "error", err)
		return nil, refuse(pbca.HandshakeRejectCode_REJECT_BAD_REQUEST, err)
	}
	peerRole := req.Role
	if peerRole == "" {
		logger.Error("invalid role in peer message")
		return nil, refuse(pbca.HandshakeRejectCode_REJECT_BAD_REQUEST, fmt.Errorf("invalid role in peer message"))
	}
	app := req.App
	if app == "" {
		logger.Error("invalid app in peer message")
		return nil, refuse(pbca.HandshakeRejectCode_REJECT_BAD_REQUEST, fmt.Errorf("invalid app in peer message"))
	}
	if peerRole == "bootstrap" {
		op = opBootstrap
		if len(req.Token) == 0 {
			logger.Error("invalid bootstrap token in peer message")
			return nil, refuse(pbca.HandshakeRejectCode_REJECT_BAD_REQUEST, fmt.Errorf("invalid bootstrap token in peer message"))
		}
		commonName, err := ca.bootStrapHandshake(logger, active, req, validateCommonName)
		return &HandshakeResult{CommonName: commonName, App: "bootstrap", AdditionalData: req}, err
	}
	peerCert := req.X509
	if len(peerCert) == 0 {
		logger.Error("failed to get peer certificate from object")
		return nil, refuse(pbca.HandshakeRejectCode_REJECT_BAD_REQUEST, fmt.Errorf("invalid peer certificate object"))
	}
	var cert *x509.Certificate
	if peerRole == "update_cert" {
		// A renewal may present a certificate that expired within the window (see
		// renew_expired.go); every other role needs an unexpired one.
		op = opRenew
		var expired bool
		cert, expired, err = ca.verifyCertificateForRenewal(peerCert, app, validateApp)
		if expired {
			op = opRenewExpired
		}
		if err == nil && expired {
			logger.Warn("renewing an expired certificate within the expired-renewal window", "remote", active.ConnectionID(), "common_name", cert.Subject.CommonName, "not_after", cert.NotAfter)
		}
	} else {
		cert, err = ca.VerifyCertificate(peerCert, app, validateApp)
		if err != nil && rejectCodeOf(err) == pbca.HandshakeRejectCode_REJECT_CERT_EXPIRED {
			// Refused either way. If a renewal would be refused too, that is the reason to
			// give: the client then needs a new certificate, not a renewal.
			if _, _, renewErr := ca.verifyCertificateForRenewal(peerCert, app, validateApp); renewErr != nil {
				err = renewErr
			}
		}
	}
	if err != nil {
		logger.Error("failed to verify peer certificate", "error", err)
		if rejectCodeOf(err) == pbca.HandshakeRejectCode_REJECT_CERT_NOT_CURRENT {
			// What the index says about a certificate is told only to the holder of its key.
			if c, perr := x509.ParseCertificate(peerCert); perr != nil || verifyClientSignature(c.PublicKey, slices.Concat(active.GetTranscript(), []byte(app)), req.Sig) != nil {
				err = refuse(pbca.HandshakeRejectCode_REJECT_BAD_REQUEST, err)
			}
		}
		return nil, err
	}
	sig := req.Sig
	if len(sig) == 0 {
		logger.Error("invalid signature in peer message")
		return nil, refuse(pbca.HandshakeRejectCode_REJECT_BAD_REQUEST, fmt.Errorf("invalid signature in peer message"))
	}
	transcript := active.GetTranscript()
	slog.Debug("handshake transcript", "data", fmt.Sprintf("%x", transcript))
	err = verifyClientSignature(cert.PublicKey, append(transcript, app...), sig)
	if err != nil {
		logger.Error("failed to verify peer signature", "error", err)
		return nil, refuse(pbca.HandshakeRejectCode_REJECT_BAD_REQUEST, fmt.Errorf("failed to verify peer signature: %w", err))
	}
	logger.Info("peer certificate verified", "remote", active.ConnectionID(), "common_name", cert.Subject.CommonName, "app", app)
	if _, marked, _ := ca.certApp(cert); marked && peerRole == "update_cert" {
		return nil, refuse(pbca.HandshakeRejectCode_REJECT_RENEWAL_NOT_ALLOWED, fmt.Errorf("%q may not renew its own certificate", cert.Subject.CommonName))
	}
	// Only after the signature: presenting the current certificate proves its holder has
	// it, so the previous one (kept after a renewal, see renew_grace.go) can go. A failure
	// here leaves the previous certificate usable until its own expiry; it does not make
	// this valid certificate fail. It also records what the holder has (presented.go).
	if err := ca.certPresented(cert); err != nil {
		logger.Error("failed to record the presented certificate (a previous one stays accepted)", "common_name", cert.Subject.CommonName, "error", err)
	}
	err = ca.sendControlPlaneResponse(logger, role, append(transcript, app...), active)
	if err != nil {
		return nil, err
	}
	if peerRole == "update_cert" {
		answer = rejectInCertificate
		return &HandshakeResult{CommonName: cert.Subject.CommonName, App: "update_cert", Certificate: cert}, ca.updateHandshake(ctx, logger, active, cert.Subject.CommonName, app, peerCert, cert)
	}
	return &HandshakeResult{CommonName: cert.Subject.CommonName, App: app, Certificate: cert}, nil
}

func (ca *CA) DoMigration(migrator func(old storage.CertificateStorage) (storage.CertificateStorage, error)) error {
	ca.caLock.Lock()
	oldStorage := ca.storage
	ca.storage = nil
	ca.caLock.Unlock()
	if oldStorage == nil {
		return ErrOnMigration
	}
	newStorage, err := migrator(oldStorage)
	if err != nil {
		ca.caLock.Lock()
		ca.storage = oldStorage
		ca.caLock.Unlock()
		return err
	}
	ca.caLock.Lock()
	ca.storage = newStorage
	err = ca.saveCAState()
	ca.caLock.Unlock()
	return err
}

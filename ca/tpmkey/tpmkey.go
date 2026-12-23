// Package tpmkey keeps the private key of a client's certificate in the machine's TPM 2.0:
// it is the ca.KeyStore for which reading the saved certificate file does not give away the
// identity (docs/node-key.md).
//
// The TPM makes an ECDSA P-256 key and never lets it out (fixedTPM, fixedParent). What is
// saved is the key wrapped by the TPM's storage root key: only the TPM that made it can load
// it, and no longer once that TPM is cleared. Nothing is stored in the TPM itself, so a key
// needs no handle allocated to it, and one that a renewal replaced leaves nothing behind.
//
// The saved form is the ASN.1 "TSS2 PRIVATE KEY" (draft-bottomley-tpm2-keys, a loadable
// key), which the OpenSSL TPM 2.0 providers read too.
package tpmkey

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"math/big"
	"sync"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
)

// DefaultDevice is the kernel's TPM resource manager. Unlike /dev/tpm0 it can be open in
// several processes, and it unloads what a process left loaded.
const DefaultDevice = "/dev/tpmrm0"

// ErrWrongTPM is returned for a saved key that this TPM cannot unwrap.
var ErrWrongTPM = errors.New("this TPM did not make the saved key, or was cleared since (the certificate file came from another machine, or the machine's TPM or mainboard was replaced), or the file is damaged: set the certificate file aside and enroll again with a new bootstrap token")

// Store makes and loads keys in one TPM. It implements ca.KeyStore.
type Store struct {
	open func() (transport.TPMCloser, error)
	// mu: one operation at a time, for a TPM that is not behind a resource manager.
	mu sync.Mutex
}

// Open returns the store for the TPM at device ("" is DefaultDevice). It makes one key and
// signs with it, so that a TPM that is missing, not accessible to this user, or without
// P-256 is found here and not at the first renewal.
func Open(device string) (*Store, error) {
	if device == "" {
		device = DefaultDevice
	}
	s := New(func() (transport.TPMCloser, error) { return linuxtpm.Open(device) })
	if _, err := s.NewKey(); err != nil {
		return nil, fmt.Errorf("TPM key store at %s: %w", device, err)
	}
	return s, nil
}

// New returns the store for the TPM that open connects to. It is opened for each operation
// and closed after it: a client signs once per connection and per renewal, and an open
// device would otherwise have to be closed with every certificate that is dropped.
func New(open func() (transport.TPMCloser, error)) *Store { return &Store{open: open} }

// NewKey makes a key in the TPM. The result is a *Key.
func (s *Store) NewKey() (crypto.Signer, error) {
	var k *Key
	err := s.withParent(func(t transport.TPM, parent tpm2.AuthHandle) error {
		created, err := tpm2.Create{ParentHandle: parent, InPublic: tpm2.New2B(keyTemplate)}.Execute(t)
		if err != nil {
			return fmt.Errorf("make a P-256 key in the TPM: %w", err)
		}
		k, err = s.key(created.OutPublic, created.OutPrivate)
		return err
	})
	if err != nil {
		return nil, err
	}
	if err := k.check(); err != nil {
		return nil, err
	}
	return k, nil
}

// LoadKey returns the key that MarshalSavedKey saved, after signing with it once. A key that
// this TPM cannot unwrap is ErrWrongTPM.
func (s *Store) LoadKey(saved []byte) (crypto.Signer, error) {
	var f keyFile
	if rest, err := asn1.Unmarshal(saved, &f); err != nil {
		return nil, fmt.Errorf("parse the saved TPM key: %w", err)
	} else if len(rest) != 0 {
		return nil, fmt.Errorf("parse the saved TPM key: %d bytes after it", len(rest))
	}
	if !f.Type.Equal(oidLoadableKey) || !f.EmptyAuth || f.Parent != int64(tpm2.TPMRHOwner) {
		return nil, fmt.Errorf("the saved TPM key (type %v, parent %#x, without password: %v) is not one this store makes", f.Type, f.Parent, f.EmptyAuth)
	}
	pub, err := tpm2.Unmarshal[tpm2.TPM2BPublic](f.Pubkey)
	if err != nil {
		return nil, fmt.Errorf("parse the saved TPM key's public part: %w", err)
	}
	priv, err := tpm2.Unmarshal[tpm2.TPM2BPrivate](f.Privkey)
	if err != nil {
		return nil, fmt.Errorf("parse the saved TPM key's private part: %w", err)
	}
	k, err := s.key(*pub, *priv)
	if err != nil {
		return nil, err
	}
	if err := k.check(); err != nil {
		return nil, err
	}
	return k, nil
}

// withParent runs f with the TPM open and the storage root key loaded. The root key is
// derived from the TPM's seed each time; the same template gives the same key until the TPM
// is cleared.
func (s *Store) withParent(f func(t transport.TPM, parent tpm2.AuthHandle) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.open()
	if err != nil {
		return fmt.Errorf("open the TPM: %w", err)
	}
	defer t.Close()
	srk, err := tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: tpm2.New2B(parentTemplate)}.Execute(t)
	if err != nil {
		if errors.Is(err, tpm2.TPMRCBadAuth) || errors.Is(err, tpm2.TPMRCAuthFail) {
			return fmt.Errorf("the TPM's owner hierarchy has a password, which is not supported: %w", err)
		}
		return fmt.Errorf("derive the TPM's storage root key: %w", err)
	}
	defer flush(t, srk.ObjectHandle)
	return f(t, tpm2.AuthHandle{Handle: srk.ObjectHandle, Name: srk.Name, Auth: tpm2.PasswordAuth(nil)})
}

// flush unloads handle. Behind the resource manager closing the device does it too; without
// one, a TPM has room for as few as three loaded objects.
func flush(t transport.TPM, handle tpm2.TPMHandle) {
	_, _ = tpm2.FlushContext{FlushHandle: handle}.Execute(t)
}

// Key is a private key that only its TPM can use. It implements crypto.Signer and
// ca.SavedKey.
type Key struct {
	store  *Store
	public *ecdsa.PublicKey
	pub    tpm2.TPM2BPublic
	priv   tpm2.TPM2BPrivate // wrapped by the storage root key
}

func (s *Store) key(pub tpm2.TPM2BPublic, priv tpm2.TPM2BPrivate) (*Key, error) {
	public, err := publicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("public part of the TPM key: %w", err)
	}
	return &Key{store: s, public: public, pub: pub, priv: priv}, nil
}

func publicKey(pub tpm2.TPM2BPublic) (*ecdsa.PublicKey, error) {
	area, err := pub.Contents()
	if err != nil {
		return nil, err
	}
	if area.Type != tpm2.TPMAlgECC {
		return nil, errors.New("not an elliptic curve key")
	}
	params, err := area.Parameters.ECCDetail()
	if err != nil {
		return nil, err
	}
	if params.CurveID != tpm2.TPMECCNistP256 {
		return nil, fmt.Errorf("curve %#x, want P-256", uint16(params.CurveID))
	}
	point, err := area.Unique.ECC()
	if err != nil {
		return nil, err
	}
	const size = 32
	if len(point.X.Buffer) > size || len(point.Y.Buffer) > size {
		return nil, errors.New("coordinate longer than 32 bytes")
	}
	// A TPM may leave out leading zeros.
	raw := make([]byte, 1+2*size)
	raw[0] = 4
	copy(raw[1+size-len(point.X.Buffer):], point.X.Buffer)
	copy(raw[1+2*size-len(point.Y.Buffer):], point.Y.Buffer)
	return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
}

// Public returns the *ecdsa.PublicKey.
func (k *Key) Public() crypto.PublicKey { return k.public }

// Sign returns the ASN.1 ECDSA signature of digest, which has to be a SHA-256 one. The
// random numbers are the TPM's own.
func (k *Key) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil || opts.HashFunc() != crypto.SHA256 || len(digest) != sha256.Size {
		return nil, errors.New("a TPM key signs only SHA-256 digests")
	}
	var sig *tpm2.TPMSSignatureECC
	err := k.store.withParent(func(t transport.TPM, parent tpm2.AuthHandle) error {
		loaded, err := tpm2.Load{ParentHandle: parent, InPrivate: k.priv, InPublic: k.pub}.Execute(t)
		if errors.Is(err, tpm2.TPMRCIntegrity) {
			return fmt.Errorf("%w: %w", ErrWrongTPM, err)
		}
		if err != nil {
			return fmt.Errorf("load the key into the TPM: %w", err)
		}
		defer flush(t, loaded.ObjectHandle)
		signed, err := tpm2.Sign{
			KeyHandle:  tpm2.AuthHandle{Handle: loaded.ObjectHandle, Name: loaded.Name, Auth: tpm2.PasswordAuth(nil)},
			Digest:     tpm2.TPM2BDigest{Buffer: digest},
			InScheme:   tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull}, // the key's own
			Validation: tpm2.TPMTTKHashCheck{Tag: tpm2.TPMSTHashCheck, Hierarchy: tpm2.TPMRHNull},
		}.Execute(t)
		if err != nil {
			return fmt.Errorf("sign in the TPM: %w", err)
		}
		sig, err = signed.Signature.Signature.ECDSA()
		return err
	})
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(struct{ R, S *big.Int }{
		new(big.Int).SetBytes(sig.SignatureR.Buffer), new(big.Int).SetBytes(sig.SignatureS.Buffer)})
}

// check signs once and verifies the result against the public key.
func (k *Key) check() error {
	digest := sha256.Sum256([]byte("kscale/ca/tpmkey check"))
	sig, err := k.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		return err
	}
	if !ecdsa.VerifyASN1(k.public, digest[:], sig) {
		return errors.New("the TPM's signature does not verify with the key's public part")
	}
	return nil
}

// MarshalSavedKey returns the key as only its TPM can load it (Store.LoadKey).
func (k *Key) MarshalSavedKey() ([]byte, error) {
	return asn1.Marshal(keyFile{
		Type:      oidLoadableKey,
		EmptyAuth: true,
		Parent:    int64(tpm2.TPMRHOwner),
		Pubkey:    tpm2.Marshal(k.pub),
		Privkey:   tpm2.Marshal(k.priv),
	})
}

// keyFile is TPMKey of draft-bottomley-tpm2-keys (section 3.1), without the optional fields
// for what this store does not do: policies, imported keys, RSA parents. A file that has one
// of them does not parse.
type keyFile struct {
	Type      asn1.ObjectIdentifier
	EmptyAuth bool `asn1:"explicit,tag:0,optional"`
	Parent    int64
	Pubkey    []byte // TPM2B_PUBLIC
	Privkey   []byte // TPM2B_PRIVATE
}

var oidLoadableKey = asn1.ObjectIdentifier{2, 23, 133, 10, 1, 3}

// keyTemplate is the client's key. It has no password: whoever may use the TPM on this
// machine and read the certificate file may use the key, but not take it away. NoDA, so that
// wrong passwords for other objects of the TPM do not lock the client out.
var keyTemplate = tpm2.TPMTPublic{
	Type:    tpm2.TPMAlgECC,
	NameAlg: tpm2.TPMAlgSHA256,
	ObjectAttributes: tpm2.TPMAObject{
		FixedTPM:            true,
		FixedParent:         true,
		SensitiveDataOrigin: true,
		UserWithAuth:        true,
		NoDA:                true,
		SignEncrypt:         true,
	},
	Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
		CurveID: tpm2.TPMECCNistP256,
		Scheme: tpm2.TPMTECCScheme{
			Scheme:  tpm2.TPMAlgECDSA,
			Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSigSchemeECDSA{HashAlg: tpm2.TPMAlgSHA256}),
		},
	}),
}

// parentTemplate is the P-256 storage root key that the key file format prescribes for a
// parent given as a hierarchy: the TCG's template H-2, whose unique field is empty.
var parentTemplate = func() tpm2.TPMTPublic {
	t := tpm2.ECCSRKTemplate
	t.Unique = tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{})
	return t
}()

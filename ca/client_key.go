package ca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"log/slog"

	pbca "github.com/on-keyday/kscale/protobuf/proto/ca"
)

// The key of a client's certificate: which kinds the CA issues for, how each signs, and
// where the private half lives (docs/node-key.md).

// The kinds of key a client may enroll, as pubkey_kind in ca.proto. What a client signs is
// the same bytes for both kinds; only the signature differs.
const (
	// KeyKindEd25519: pubkey is the 32 bytes of RFC 8032, the signature is pure Ed25519.
	KeyKindEd25519 = "ed25519"
	// KeyKindECDSAP256: pubkey is the 65-byte uncompressed point (SEC 1, 2.3.3), the
	// signature is ECDSA over the SHA-256 of the signed bytes, in ASN.1 DER. TPMs have this
	// kind and not Ed25519.
	KeyKindECDSAP256 = "ecdsa-p256"
)

// encodeClientKey is the pubkey_kind and pubkey to send for pub.
func encodeClientKey(pub crypto.PublicKey) (kind string, raw []byte, _ error) {
	switch pub := pub.(type) {
	case ed25519.PublicKey:
		return KeyKindEd25519, pub, nil
	case *ecdsa.PublicKey:
		if pub.Curve != elliptic.P256() {
			break
		}
		raw, err := pub.Bytes()
		if err != nil {
			return "", nil, fmt.Errorf("encode public key: %w", err)
		}
		return KeyKindECDSAP256, raw, nil
	}
	return "", nil, fmt.Errorf("unsupported public key type %T: want Ed25519 or ECDSA P-256", pub)
}

// decodeClientKey is the inverse of encodeClientKey, for bytes from the network.
func decodeClientKey(kind string, raw []byte) (crypto.PublicKey, error) {
	switch kind {
	case KeyKindEd25519:
		// Checked here because ed25519.Verify panics on any other length.
		if len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("ed25519 public key of %d bytes, want %d", len(raw), ed25519.PublicKeySize)
		}
		return ed25519.PublicKey(raw), nil
	case KeyKindECDSAP256:
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
		if err != nil {
			return nil, fmt.Errorf("ecdsa-p256 public key: %w", err)
		}
		return pub, nil
	default:
		return nil, fmt.Errorf("unsupported pubkey_kind: %q", kind)
	}
}

// signAsClient signs msg the way key's kind does.
func signAsClient(key crypto.Signer, msg []byte) ([]byte, error) {
	hash := crypto.Hash(0)
	if _, ok := key.Public().(*ecdsa.PublicKey); ok {
		hash = crypto.SHA256
	}
	return crypto.SignMessage(key, rand.Reader, msg, hash)
}

// verifyClientSignature checks a signature made by signAsClient. The algorithm follows from
// the key: a certificate's SignatureAlgorithm is that of the CA's key, not of its own.
func verifyClientSignature(pub crypto.PublicKey, msg, sig []byte) error {
	switch pub := pub.(type) {
	case ed25519.PublicKey:
		if len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, msg, sig) {
			return nil
		}
		return errors.New("ed25519 verification failure")
	case *ecdsa.PublicKey:
		if pub.Curve != elliptic.P256() {
			return fmt.Errorf("unsupported ECDSA curve %s", pub.Curve.Params().Name)
		}
		if sum := sha256.Sum256(msg); ecdsa.VerifyASN1(pub, sum[:], sig) {
			return nil
		}
		return errors.New("ecdsa-p256 verification failure")
	default:
		return fmt.Errorf("unsupported public key type %T", pub)
	}
}

// KeyStore is where a client keeps the private key of its certificate. The key made for an
// enrollment or a renewal comes from it (BootstrapInfo.Keys). FileKeys is the default;
// ca/tpmkey keeps the key in a TPM.
type KeyStore interface {
	// NewKey makes a key of one of the kinds above. When the key is a SavedKey, that is what
	// DumpResult saves for it; any other is saved as PKCS#8.
	NewKey() (crypto.Signer, error)
	// LoadKey returns the key a SavedKey of this store was saved as, once it has shown that
	// the key can sign.
	LoadKey(saved []byte) (crypto.Signer, error)
}

// SavedKey is a private key with a saved form of its own, one that is not the key itself.
// The form must not parse as PKCS#8.
type SavedKey interface {
	crypto.Signer
	MarshalSavedKey() ([]byte, error)
}

// ErrKeyElsewhere is returned for a saved certificate whose key is in a TPM when no store
// for it was given. The key is not replaced by one in the file without being asked to.
var ErrKeyElsewhere = errors.New("the saved private key is held by a TPM, and the TPM key store is not selected")

// ErrKeyNotLoaded is returned, with the reason, for a saved certificate whose key is in a
// store (not in the file) and could not be loaded from there. Such a file is not a broken
// one: the key may be usable by another process, or again later.
var ErrKeyNotLoaded = errors.New("the saved private key is not in the file, and could not be loaded from where it is")

type fileKeys struct{ kind string }

// FileKeys keeps the key itself, of the given kind, in the saved certificate file: whoever
// reads the file has the identity.
func FileKeys(kind string) (KeyStore, error) {
	switch kind {
	case KeyKindEd25519, KeyKindECDSAP256:
		return fileKeys{kind}, nil
	default:
		return nil, fmt.Errorf("unsupported public key kind: %s", kind)
	}
}

func (f fileKeys) NewKey() (crypto.Signer, error) {
	if f.kind == KeyKindECDSAP256 {
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	return priv, err
}

// LoadKey is reached only for what is not PKCS#8 (loadPrivateKey).
func (f fileKeys) LoadKey(saved []byte) (crypto.Signer, error) {
	if isTPMKeyFile(saved) {
		return nil, ErrKeyElsewhere
	}
	_, err := x509.ParsePKCS8PrivateKey(saved)
	return nil, fmt.Errorf("failed to parse private key: %w", err)
}

// keyStoreOrDefault is keys, or Ed25519 keys in the file for nil.
func keyStoreOrDefault(keys KeyStore) KeyStore {
	if keys == nil {
		return fileKeys{KeyKindEd25519}
	}
	return keys
}

func marshalPrivateKey(key crypto.Signer) ([]byte, error) {
	if k, ok := key.(SavedKey); ok {
		return k.MarshalSavedKey()
	}
	return x509.MarshalPKCS8PrivateKey(key)
}

// loadPrivateKey reads what marshalPrivateKey wrote. A PKCS#8 key loads whatever the store
// is, so that a client whose store changes keeps its identity: the next renewal makes the
// new key in the store.
func loadPrivateKey(saved []byte, keys KeyStore) (crypto.Signer, error) {
	keys = keyStoreOrDefault(keys)
	parsed, err := x509.ParsePKCS8PrivateKey(saved)
	if err != nil {
		key, err := keys.LoadKey(saved)
		if _, file := keys.(fileKeys); err != nil && (!file || errors.Is(err, ErrKeyElsewhere)) {
			return nil, fmt.Errorf("%w: %w", ErrKeyNotLoaded, err)
		}
		return key, err
	}
	signer, ok := parsed.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("private key is not a crypto.Signer")
	}
	if _, file := keys.(fileKeys); !file {
		slog.Warn("the saved private key is still in the certificate file, not in the selected key store; the next renewal replaces it with one that is")
	}
	return signer, nil
}

// isTPMKeyFile reports that der is a TSS2 private key (the ASN.1 form for TPM 2.0 keys that
// ca/tpmkey writes), by the OID it starts with.
func isTPMKeyFile(der []byte) bool {
	var seq asn1.RawValue
	if rest, err := asn1.Unmarshal(der, &seq); err != nil || len(rest) != 0 || seq.Tag != asn1.TagSequence {
		return false
	}
	var oid asn1.ObjectIdentifier
	if _, err := asn1.Unmarshal(seq.Bytes, &oid); err != nil {
		return false
	}
	return oid.Equal(asn1.ObjectIdentifier{2, 23, 133, 10, 1, 3})
}

// keyKindHint adds to a refusal of a client that uses a key of kind what the refusal cannot say:
// a control plane from before ecdsa-p256 answers it like any malformed request.
func keyKindHint(kind string, err error) error {
	var r *HandshakeRejectedError
	if kind == KeyKindEd25519 || !errors.As(err, &r) || r.Code != pbca.HandshakeRejectCode_REJECT_BAD_REQUEST {
		return err
	}
	return fmt.Errorf("%w (the client uses an %s key, which a control plane from before that kind refuses: upgrade the control plane first)", err, kind)
}

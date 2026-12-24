package ca

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/on-keyday/kscale/ca/storage"
	pbca "github.com/on-keyday/kscale/protobuf/proto/ca"
	"github.com/on-keyday/objtrsf/objproto"
	"github.com/on-keyday/objtrsf/objproto/packet"
)

func p256Key(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	return must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
}

func certKey(t *testing.T, boot *BootstrapInfo) crypto.PublicKey {
	t.Helper()
	return must(x509.ParseCertificate(boot.SelfCert)).PublicKey
}

// A P-256 key enrolls, connects, renews to another P-256 key and connects with that, under
// the Ed25519 CA.
func TestP256EnrollHandshakeRenew(t *testing.T) {
	e := newGraceEnv(t)
	const cn = "p256.grace.test"
	boot, err := BootstrapProtocol(context.Background(), e.cid(t), e.sess, KeyKindECDSAP256, cn, e.token(t, time.Minute), "app", e.pin(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.handshake(boot); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	renewed, err := e.renew(cn, boot)
	if err != nil {
		t.Fatalf("renew: %v", err)
	}
	old, ok := certKey(t, boot).(*ecdsa.PublicKey)
	if !ok || !old.Equal(boot.PrivateKey.Public()) {
		t.Fatalf("enrolled certificate has key %T, want the client's P-256 key", certKey(t, boot))
	}
	next, ok := certKey(t, renewed).(*ecdsa.PublicKey)
	if !ok || next.Equal(old) {
		t.Fatalf("renewed certificate has key %T (same as before: %v), want a new P-256 key", certKey(t, renewed), ok)
	}
	loaded, err := LoadCertInfo(must(renewed.DumpResult()))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.handshake(loaded); err != nil {
		t.Fatalf("handshake with the renewed certificate, saved and loaded: %v", err)
	}
}

// A renewal may change the kind of key, in both directions.
func TestRenewChangesKeyKind(t *testing.T) {
	e := newGraceEnv(t)
	const cn = "kinds.grace.test"
	boot := e.enroll(t, cn, time.Hour)
	boot.Keys = must(FileKeys(KeyKindECDSAP256))
	p256, err := e.renew(cn, boot)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := certKey(t, p256).(*ecdsa.PublicKey); !ok {
		t.Fatalf("renewed key is %T, want P-256", certKey(t, p256))
	}
	p256.Keys = nil
	back, err := e.renew(cn, p256)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := certKey(t, back).(ed25519.PublicKey); !ok {
		t.Fatalf("renewed key is %T, want Ed25519", certKey(t, back))
	}
	if err := e.handshake(back); err != nil {
		t.Fatal(err)
	}
}

// dial connects to the CA without sending anything.
func (e *graceEnv) dial(t *testing.T) objproto.Connection {
	t.Helper()
	conn, err := objproto.DoECDHHandshake(context.Background(), e.sess, mustCID(), ecdh.P521(), packet.CommonKeyKind_Aes128Gcm)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

type badKeyCase struct {
	name, kind string
	raw        []byte
	sign       func(signed []byte) []byte
}

func badKeyCases(t *testing.T) []badKeyCase {
	key, other := p256Key(t), p256Key(t)
	raw := must(key.PublicKey.Bytes())
	offCurve := append([]byte{}, raw...)
	offCurve[64] ^= 1
	edPub, edPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	good := func(b []byte) []byte { return must(signAsClient(key, b)) }
	edGood := func(b []byte) []byte { return ed25519.Sign(edPriv, b) }
	return []badKeyCase{
		{"p256 signature by another key", KeyKindECDSAP256, raw, func(b []byte) []byte { return must(signAsClient(other, b)) }},
		{"p256 signature over something else", KeyKindECDSAP256, raw, func(b []byte) []byte { return good(b[1:]) }},
		{"p256 signature that is not DER", KeyKindECDSAP256, raw, func([]byte) []byte { return make([]byte, 64) }},
		{"p256 point off the curve", KeyKindECDSAP256, offCurve, good},
		{"p256 point compressed", KeyKindECDSAP256, elliptic.MarshalCompressed(elliptic.P256(), key.X, key.Y), good},
		{"p256 key sent as ed25519", KeyKindEd25519, raw, good},
		{"ed25519 key sent as p256", KeyKindECDSAP256, edPub, edGood},
		{"ed25519 key cut short", KeyKindEd25519, edPub[:31], edGood}, // ed25519.Verify would panic
		{"unknown kind", "ecdsa-p384", raw, good},
	}
}

func TestEnrollRefusesBadKeyOrSignature(t *testing.T) {
	e := newGraceEnv(t)
	token := e.token(t, time.Minute)
	const cn = "bad.grace.test"
	for _, c := range badKeyCases(t) {
		t.Run(c.name, func(t *testing.T) {
			conn := e.dial(t)
			req := &pbca.HandshakeRequest{Role: "bootstrap", App: "app", PubkeyKind: c.kind, Pubkey: c.raw, CommonName: cn, Token: token,
				Sig: c.sign(concatBootStrap(c.raw, cn, token, "app", conn.GetTranscript()))}
			if _, _, err := conn.SendMessage(mustEncodeProto(req)); err != nil {
				t.Fatal(err)
			}
			resp := must(decodeHandshakeResponse(must(conn.ReceiveMessageTimeout(context.Background(), 5*time.Second))))
			if resp.Reject == nil {
				t.Fatal("not refused")
			}
			wantReject(t, bootstrapRejectedError(resp.Reject, conn.GetTranscript(), e.pin(t)), pbca.HandshakeRejectCode_REJECT_BAD_REQUEST, RejectConfig)
		})
	}
	if err := e.bootstrap(t, cn, token, "app", e.pin(t)); err != nil {
		t.Fatalf("the refused requests spent the token: %v", err)
	}
}

func TestRenewRefusesBadKeyOrSignature(t *testing.T) {
	e := newGraceEnv(t)
	const cn = "badrenew.grace.test"
	boot := e.enroll(t, cn, time.Hour)
	roots := must(boot.TrustAnchors())
	for _, c := range badKeyCases(t) {
		t.Run(c.name, func(t *testing.T) {
			conn := e.dial(t)
			if err := HandshakeProtocolEx(context.Background(), conn, "update_cert", "app", boot); err != nil {
				t.Fatal(err)
			}
			req := &pbca.UpdateCertRequest{PubkeyKind: c.kind, Pubkey: c.raw,
				Sig: c.sign(concatUpdateCert(boot.SelfCert, c.raw, cn, "app", conn.GetTranscript()))}
			if _, _, err := conn.SendMessage(mustEncodeProto(req)); err != nil {
				t.Fatal(err)
			}
			cert := must(decodeCertificate(must(conn.ReceiveMessageTimeout(context.Background(), 5*time.Second))))
			if cert.Reject == nil {
				t.Fatal("not refused")
			}
			wantReject(t, rejectedError(cert.Reject, conn.GetTranscript(), roots), pbca.HandshakeRejectCode_REJECT_BAD_REQUEST, RejectConfig)
		})
	}
	if err := e.handshake(boot); err != nil {
		t.Fatalf("the refused renewals cost the certificate: %v", err)
	}
}

// A P-256 certificate does not connect or renew without its key.
func TestP256HandshakeRefusesAnotherKey(t *testing.T) {
	e := newGraceEnv(t)
	const cn = "p256stolen.grace.test"
	boot, err := BootstrapProtocol(context.Background(), e.cid(t), e.sess, KeyKindECDSAP256, cn, e.token(t, time.Minute), "app", e.pin(t))
	if err != nil {
		t.Fatal(err)
	}
	_, edKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, key := range map[string]crypto.Signer{"p256": p256Key(t), "ed25519": edKey} {
		stolen := *boot
		stolen.PrivateKey = key
		wantReject(t, e.handshake(&stolen), pbca.HandshakeRejectCode_REJECT_BAD_REQUEST, RejectConfig)
		if _, err := e.renew(cn, &stolen); err == nil {
			t.Fatalf("%s: renewed without the certificate's key", name)
		}
	}
	// What the index says about the certificate is still told to its holder only.
	if err := e.ca.RevokeCertificate(cn); err != nil {
		t.Fatal(err)
	}
	wantReject(t, e.handshake(boot), pbca.HandshakeRejectCode_REJECT_CERT_NOT_CURRENT, RejectCredential)
	stolen := *boot
	stolen.PrivateKey = p256Key(t)
	wantReject(t, e.handshake(&stolen), pbca.HandshakeRejectCode_REJECT_BAD_REQUEST, RejectConfig)
}

type brokenKeys struct{ err error }

func (b brokenKeys) NewKey() (crypto.Signer, error)        { return nil, b.err }
func (b brokenKeys) LoadKey([]byte) (crypto.Signer, error) { return nil, b.err }

// A store that cannot make a key fails the enrollment and the renewal, and costs neither
// the token nor the certificate.
func TestKeyStoreFailureCostsNothing(t *testing.T) {
	e := newGraceEnv(t)
	const cn = "broken.grace.test"
	broken := brokenKeys{errors.New("no TPM here")}
	token := e.token(t, time.Minute)
	if _, err := BootstrapProtocolWithKeys(context.Background(), e.cid(t), e.sess, broken, cn, token, "app", e.pin(t)); !errors.Is(err, broken.err) {
		t.Fatalf("enroll: err = %v, want the store's", err)
	}
	boot, err := BootstrapProtocolWithKeys(context.Background(), e.cid(t), e.sess, nil, cn, token, "app", e.pin(t))
	if err != nil {
		t.Fatal(err)
	}
	boot.Keys = broken
	if _, err := e.renew(cn, boot); !errors.Is(err, broken.err) {
		t.Fatalf("renew: err = %v, want the store's", err)
	}
	if err := e.handshake(boot); err != nil {
		t.Fatal(err)
	}
}

// tssKey is a software key saved the way a TPM key is, as far as its type goes.
type tssKey struct{ *ecdsa.PrivateKey }

func (tssKey) MarshalSavedKey() ([]byte, error) {
	return asn1.Marshal(struct{ Type asn1.ObjectIdentifier }{asn1.ObjectIdentifier{2, 23, 133, 10, 1, 3}})
}

// tssKeys loads its one key whatever was saved.
type tssKeys struct{ key tssKey }

func (s tssKeys) NewKey() (crypto.Signer, error)        { return s.key, nil }
func (s tssKeys) LoadKey([]byte) (crypto.Signer, error) { return s.key, nil }

// LoadOrBootstrapAndSave does not enroll over a file whose key is in a TPM, and a key that is
// not the certificate's does not load.
func TestSavedKeyInAnotherPlace(t *testing.T) {
	e := newGraceEnv(t)
	const cn, pw = "tss.grace.test", "pw"
	token := e.token(t, time.Minute)
	keys := tssKeys{tssKey{p256Key(t)}}
	boot, err := BootstrapProtocolWithKeys(context.Background(), e.cid(t), e.sess, keys, cn, token, "app", e.pin(t))
	if err != nil {
		t.Fatal(err)
	}
	dumped := must(boot.DumpResult())
	path := filepath.Join(t.TempDir(), "cert")
	if err := storage.SavePasswordEncryptedDataToFile(path, dumped, pw); err != nil {
		t.Fatal(err)
	}
	if _, tried, err := LoadOrBootstrapAndSave(context.Background(), e.sess, mustCID(), path, pw, token, cn, "app", e.pin(t)); tried || !errors.Is(err, ErrKeyElsewhere) {
		t.Fatalf("tried to enroll: %v, err = %v, want ErrKeyElsewhere", tried, err)
	}
	if _, err := LoadCertInfoWithKeys(dumped, keys); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCertInfoWithKeys(dumped, tssKeys{tssKey{p256Key(t)}}); err == nil {
		t.Fatal("loaded with a key that is not the certificate's")
	}
}

type oddKey struct{ *ecdsa.PrivateKey }

func (oddKey) MarshalSavedKey() ([]byte, error) { return []byte("key 1"), nil }

// A form that a client without the store would take for a damaged file is not saved.
func TestSavedKeyFormIsChecked(t *testing.T) {
	if saved, err := marshalPrivateKey(oddKey{p256Key(t)}); err == nil {
		t.Fatalf("saved %q", saved)
	}
}

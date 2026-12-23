package ca

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"crypto/x509"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/on-keyday/kscale/ca/bootwire"
	"github.com/on-keyday/kscale/ca/storage/index"
	pbca "github.com/on-keyday/kscale/protobuf/proto/ca"
	"github.com/on-keyday/objtrsf/objproto"
	"github.com/on-keyday/objtrsf/objproto/packet"
)

// decodeHandshakeResponse reads a HandshakeResponse-shaped message from the
// connection and returns the decoded proto value. Used in client-side
// handshake / bootstrap flows where the CA / peer sends its certificate.
func decodeHandshakeResponse(msg *objproto.Message) (*pbca.HandshakeResponse, error) {
	if msg == nil || len(msg.Data) == 0 {
		return nil, fmt.Errorf("empty handshake response")
	}
	resp := &pbca.HandshakeResponse{}
	if err := resp.Decode(msg.Data); err != nil {
		return nil, fmt.Errorf("failed to decode handshake response: %w", err)
	}
	return resp, nil
}

func decodeCertificate(msg *objproto.Message) (*pbca.Certificate, error) {
	if msg == nil || len(msg.Data) == 0 {
		return nil, fmt.Errorf("empty certificate message")
	}
	cert := &pbca.Certificate{}
	if err := cert.Decode(msg.Data); err != nil {
		return nil, fmt.Errorf("failed to decode certificate: %w", err)
	}
	return cert, nil
}

func mustEncodeProto(msg interface {
	Append([]byte) ([]byte, error)
}) []byte {
	body, err := msg.Append(nil)
	if err != nil {
		panic(fmt.Errorf("encode proto: %w", err))
	}
	return body
}

type BootstrapInfo struct {
	// CACert is the CA certificate received at bootstrap.
	CACert []byte
	// ExtraCACerts are trust anchors besides CACert: during a root-CA rollover the
	// client trusts the old and the new CA at once (docs/ca-rollover.md). Handshake
	// and renewal verify against CACert and all of these, and renewal carries them
	// over to the renewed BootstrapInfo.
	ExtraCACerts [][]byte
	PeerCert     []byte
	SelfCert     []byte
	PrivateKey   crypto.Signer
}

// bootInfoBundleMagic is the magic of bootwire.BootInfoBundle.
var bootInfoBundleMagic = [4]byte{'K', 'S', 'C', 'B'}

// TrustAnchors returns a pool holding CACert and every ExtraCACerts entry.
func (info *BootstrapInfo) TrustAnchors() (*x509.CertPool, error) {
	roots := x509.NewCertPool()
	caCert, err := x509.ParseCertificate(info.CACert)
	if err != nil {
		return nil, fmt.Errorf("failed to parse CA certificate: %w", err)
	}
	roots.AddCert(caCert)
	for i, der := range info.ExtraCACerts {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("failed to parse extra CA certificate %d: %w", i, err)
		}
		roots.AddCert(c)
	}
	return roots, nil
}

// DumpResult encodes info for saving. With no ExtraCACerts it is the bare
// index.BootInfo that binaries before the CA bundle wrote and can read; with some it
// is a bootwire.BootInfoBundle wrapping that BootInfo. LoadCertInfo reads both.
func (info *BootstrapInfo) DumpResult() ([]byte, error) {
	boot, err := info.dumpBootInfo()
	if err != nil {
		return nil, err
	}
	if len(info.ExtraCACerts) == 0 {
		return boot, nil
	}
	bundle := bootwire.BootInfoBundle{Magic: bootInfoBundleMagic}
	if !bundle.SetBoot(boot) {
		return nil, fmt.Errorf("boot info too large: %d bytes", len(boot))
	}
	extras := make([]bootwire.CACert, len(info.ExtraCACerts))
	for i, der := range info.ExtraCACerts {
		if !extras[i].SetDer(der) {
			return nil, fmt.Errorf("extra CA certificate %d too large: %d bytes", i, len(der))
		}
	}
	if !bundle.SetExtraCaCerts(extras) {
		return nil, fmt.Errorf("too many extra CA certificates: %d", len(extras))
	}
	return bundle.Append(nil)
}

func (info *BootstrapInfo) dumpBootInfo() ([]byte, error) {
	boot := index.BootInfo{}
	if !boot.PeerCert.SetCertificate(info.PeerCert) {
		return nil, fmt.Errorf("failed to set peer certificate")
	}
	if info.CACert != nil && subtle.ConstantTimeCompare(info.CACert, info.PeerCert) != 1 {
		boot.SetPeerIsSelfSigned(false)
		iss := index.IssuedCert{}
		if !iss.SetCertificate(info.CACert) {
			return nil, fmt.Errorf("failed to set CA certificate")
		}
		if !boot.SetCaCert(iss) {
			return nil, fmt.Errorf("failed to set CA certificate")
		}
	} else {
		boot.SetPeerIsSelfSigned(true)
	}
	if !boot.SelfCert.Cert.SetCertificate(info.SelfCert) {
		return nil, fmt.Errorf("failed to set self certificate")
	}
	privBytes, err := x509.MarshalPKCS8PrivateKey(info.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal private key: %w", err)
	}
	if !boot.SelfCert.SetPrivateKey(privBytes) {
		return nil, fmt.Errorf("failed to set private key")
	}
	return boot.Encode()
}

func LoadCertInfo(data []byte) (*BootstrapInfo, error) {
	if len(data) >= len(bootInfoBundleMagic) && bytes.Equal(data[:len(bootInfoBundleMagic)], bootInfoBundleMagic[:]) {
		bundle := bootwire.BootInfoBundle{}
		if err := bundle.DecodeExact(data); err != nil {
			return nil, fmt.Errorf("failed to decode bootstrap info bundle: %w", err)
		}
		result, err := loadBootInfo(bundle.Boot)
		if err != nil {
			return nil, err
		}
		for _, c := range bundle.ExtraCaCerts {
			result.ExtraCACerts = append(result.ExtraCACerts, bytes.Clone(c.Der))
		}
		return result, nil
	}
	return loadBootInfo(data)
}

func loadBootInfo(data []byte) (*BootstrapInfo, error) {
	boot := index.BootInfo{}
	if err := boot.DecodeExact(data); err != nil {
		return nil, fmt.Errorf("failed to decode bootstrap info: %w", err)
	}
	privKey, err := x509.ParsePKCS8PrivateKey(boot.SelfCert.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("failed to parse private key: %w", err)
	}
	signer, ok := privKey.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("private key is not a crypto.Signer")
	}
	result := &BootstrapInfo{
		PeerCert:   boot.PeerCert.Certificate,
		SelfCert:   boot.SelfCert.Cert.Certificate,
		PrivateKey: signer,
	}
	if ca := boot.CaCert(); ca != nil {
		result.CACert = ca.Certificate
	} else {
		result.CACert = result.PeerCert
	}
	return result, nil
}

// BootstrapProtocol enrolls commonName with bootToken and returns the issued
// certificate and the CA to trust from then on. pin decides whether that CA is the
// one the caller expects: a CA no pin names fails the bootstrap before anything is
// returned (the peer has seen the token either way). With no pins the presented
// CA is trusted on first use and a warning is logged, unless pin.Require is set,
// in which case the bootstrap fails before connecting.
func BootstrapProtocol(ctx context.Context, peer objproto.ConnectionID, sess objproto.Endpoint, pubKeyKind string, commonName string, bootToken []byte, usage string, pin CAPinPolicy) (*BootstrapInfo, error) {
	if err := pin.checkBeforeConnect(); err != nil {
		return nil, err
	}
	conn, err := objproto.DoECDHHandshake(ctx, sess, peer, ecdh.P521(), packet.CommonKeyKind_Aes128Gcm)
	if err != nil {
		return nil, fmt.Errorf("failed to perform ECDH handshake: %w", err)
	}
	defer conn.Close()
	slog.Debug("handshake transcript", "data", fmt.Sprintf("%x", conn.GetTranscript()))
	switch pubKeyKind {
	case "ed25519":
		return bootstrapEd25519(ctx, conn, commonName, bootToken, usage, pin)
	default:
		return nil, fmt.Errorf("unsupported public key kind: %s", pubKeyKind)
	}
}

func concatBootStrap(pubKey []byte, commonName string, bootToken []byte, app string, transcript []byte) []byte {
	signed := make([]byte, 0, len(pubKey)+len(commonName)+len(bootToken)+len(transcript)+len(app))
	signed = append(signed, pubKey...)
	signed = append(signed, []byte(commonName)...)
	signed = append(signed, bootToken...)
	signed = append(signed, []byte(app)...)
	signed = append(signed, transcript...)
	return signed
}

func bootstrapEd25519(ctx context.Context, conn objproto.Connection, commonName string, bootToken []byte, app string, pin CAPinPolicy) (*BootstrapInfo, error) {
	ed25519Pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, fmt.Errorf("failed to generate ed25519 key: %w", err)
	}
	signed := concatBootStrap([]byte(ed25519Pub), commonName, bootToken, app, conn.GetTranscript())
	signature, err := crypto.SignMessage(priv, rand.Reader, signed, crypto.Hash(0))
	if err != nil {
		return nil, fmt.Errorf("failed to sign bootstrap transcript: %w", err)
	}
	req := &pbca.HandshakeRequest{
		Role:       "bootstrap",
		App:        app,
		Sig:        signature,
		PubkeyKind: "ed25519",
		Pubkey:     []byte(ed25519Pub),
		CommonName: commonName,
		Token:      bootToken,
	}
	if _, _, err := conn.SendMessage(mustEncodeProto(req)); err != nil {
		return nil, fmt.Errorf("failed to send bootstrap message: %w", err)
	}
	// Generous timeout: the CP answers a bootstrap by minting+signing a cert, which under
	// load can take several seconds. A client that gives up earlier can try again with the
	// same token and name until the token expires, but only a few times (see
	// maxTokenCertificates), and against a control plane from before that not at all: there
	// the attempt has spent the token. Bootstrap happens once per identity, so waiting is cheap.
	msg, err := conn.ReceiveMessageTimeout(ctx, 30*time.Second)
	if err != nil {
		return nil, fmt.Errorf("failed to receive bootstrap response: %w", err)
	}
	resp, err := decodeHandshakeResponse(msg)
	if err != nil {
		return nil, err
	}
	if resp.Reject != nil {
		return nil, fmt.Errorf("bootstrap: %w", bootstrapRejectedError(resp.Reject, conn.GetTranscript(), pin))
	}
	if !resp.SelfSigned {
		return nil, fmt.Errorf("invalid bootstrap response: self_signed not set")
	}
	if len(resp.X509) == 0 {
		return nil, fmt.Errorf("invalid bootstrap response: missing x509")
	}
	parsedPeerCert, err := x509.ParseCertificate(resp.X509)
	if err != nil {
		return nil, fmt.Errorf("failed to parse peer certificate: %w", err)
	}
	parsedCaCert := parsedPeerCert // self-signed
	// Which CA to trust is decided here, by the caller's pins, not by whoever
	// answered: checked before the response signature (made with this same key, so
	// it proves nothing about which CA it is) and before anything is returned.
	if err := pin.check(parsedCaCert); err != nil {
		return nil, err
	}
	if len(pin.Pins) == 0 {
		slog.Warn("bootstrap: no CA pin given, trusting the CA the peer presented on first use; give its pin in bootstrap.<role>.ca-pin to authenticate the control plane",
			"common_name", commonName, "ca_subject", parsedCaCert.Subject.CommonName, "ca_pin", caPinOf(parsedCaCert))
	}
	result := &BootstrapInfo{
		CACert:     parsedPeerCert.Raw, // currently same as PeerCert
		PeerCert:   parsedPeerCert.Raw,
		PrivateKey: priv,
	}
	msg, err = conn.ReceiveMessageTimeout(ctx, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("failed to receive self certificate: %w", err)
	}
	cert, err := decodeCertificate(msg)
	if err != nil {
		return nil, err
	}
	if len(cert.X509) == 0 {
		return nil, fmt.Errorf("invalid self certificate message: empty x509")
	}
	signed = concatBootStrap(cert.X509, commonName, bootToken, app, conn.GetTranscript())
	if err := parsedCaCert.CheckSignature(parsedCaCert.SignatureAlgorithm, signed, resp.Sig); err != nil {
		return nil, fmt.Errorf("failed to verify bootstrap response signature: %w", err)
	}
	result.SelfCert = cert.X509
	if err := conn.Close(); err != nil {
		return nil, fmt.Errorf("failed to close connection: %w", err)
	}
	return result, nil
}

func HandshakeProtocol(ctx context.Context, sess objproto.Endpoint, cid objproto.ConnectionID, role string, app string, bootStrap *BootstrapInfo) (objproto.Connection, error) {
	conn, err := objproto.DoECDHHandshake(ctx, sess, cid, ecdh.P521(), packet.CommonKeyKind_Aes128Gcm)
	if err != nil {
		return nil, fmt.Errorf("failed to perform ECDH handshake: %w", err)
	}
	return conn, HandshakeProtocolEx(ctx, conn, role, app, bootStrap)
}

func HandshakeProtocolEx(ctx context.Context, sess objproto.Connection, role string, app string, bootStrap *BootstrapInfo) error {
	roots, err := bootStrap.TrustAnchors()
	if err != nil {
		return err
	}
	transcript := sess.GetTranscript()
	sign, err := crypto.SignMessage(bootStrap.PrivateKey, rand.Reader, append(transcript, app...), crypto.Hash(0))
	if err != nil {
		return fmt.Errorf("failed to sign handshake transcript: %w", err)
	}
	req := &pbca.HandshakeRequest{
		Role: role,
		App:  app,
		Sig:  sign,
		X509: bootStrap.SelfCert,
	}
	if _, _, err := sess.SendMessage(mustEncodeProto(req)); err != nil {
		return fmt.Errorf("failed to send handshake message: %w", err)
	}
	msg, err := sess.ReceiveMessageTimeout(ctx, 5*time.Second)
	if err != nil {
		return fmt.Errorf("failed to receive handshake response: %w", err)
	}
	resp, err := decodeHandshakeResponse(msg)
	if err != nil {
		return err
	}
	if resp.Reject != nil {
		return rejectedError(resp.Reject, transcript, roots)
	}
	if len(resp.X509) == 0 {
		return fmt.Errorf("invalid x509 in peer message")
	}
	peerCert, err := x509.ParseCertificate(resp.X509)
	if err != nil {
		return fmt.Errorf("failed to parse peer certificate: %w", err)
	}
	if len(resp.Sig) == 0 {
		return fmt.Errorf("invalid signature in peer message")
	}
	anchors := append([][]byte{bootStrap.CACert}, bootStrap.ExtraCACerts...)
	return verifyControlPlanePeer(peerCert, roots, anchors, time.Time{}, append(transcript, app...), resp.Sig)
}

func concatUpdateCert(oldCert, pubKey []byte, commonName string, app string, transcript []byte) []byte {
	signed := make([]byte, 0, len(oldCert)+len(pubKey)+len(commonName)+len(app)+len(transcript))
	signed = append(signed, oldCert...)
	signed = append(signed, pubKey...)
	signed = append(signed, []byte(commonName)...)
	signed = append(signed, []byte(app)...)
	signed = append(signed, transcript...)
	return signed
}

func UpdateCertProtocol(ctx context.Context, sess objproto.Endpoint, cid objproto.ConnectionID, commonName string, app string, bootStrap *BootstrapInfo) (*BootstrapInfo, error) {
	conn, err := objproto.DoECDHHandshake(ctx, sess, cid, ecdh.P521(), packet.CommonKeyKind_Aes128Gcm)
	if err != nil {
		return nil, fmt.Errorf("failed to perform ECDH handshake: %w", err)
	}
	defer conn.Close()
	slog.Debug("handshake transcript", "data", fmt.Sprintf("%x", conn.GetTranscript()))
	return UpdateCertProtocolEx(ctx, conn, commonName, app, bootStrap)
}

func UpdateCertProtocolEx(ctx context.Context, conn objproto.Connection, commonName string, app string, bootStrap *BootstrapInfo) (*BootstrapInfo, error) {
	err := HandshakeProtocolEx(ctx, conn, "update_cert", app, bootStrap)
	if err != nil {
		return nil, fmt.Errorf("failed to perform update certificate handshake: %w", err)
	}
	// update certificate
	newPub, newPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, fmt.Errorf("failed to generate new ed25519 key: %w", err)
	}
	signed := concatUpdateCert(bootStrap.SelfCert, newPub, commonName, app, conn.GetTranscript())
	signature, err := crypto.SignMessage(newPriv, rand.Reader, signed, crypto.Hash(0))
	if err != nil {
		return nil, fmt.Errorf("failed to sign update certificate transcript: %w", err)
	}
	req := &pbca.UpdateCertRequest{
		PubkeyKind: "ed25519",
		Pubkey:     []byte(newPub),
		Sig:        signature,
	}
	if _, _, err := conn.SendMessage(mustEncodeProto(req)); err != nil {
		return nil, fmt.Errorf("failed to send update certificate message: %w", err)
	}
	newCertMsg, err := conn.ReceiveMessageTimeout(ctx, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("failed to receive new certificate: %w", err)
	}
	cert, err := decodeCertificate(newCertMsg)
	if err != nil {
		return nil, err
	}
	roots, err := bootStrap.TrustAnchors()
	if err != nil {
		return nil, err
	}
	if cert.Reject != nil {
		return nil, fmt.Errorf("update certificate: %w", rejectedError(cert.Reject, conn.GetTranscript(), roots))
	}
	newSelfCertRaw := cert.X509
	if len(newSelfCertRaw) == 0 {
		return nil, fmt.Errorf("failed to parse new certificate: empty x509")
	}
	// check cert is signed by same CA
	newSelfCert, err := x509.ParseCertificate(newSelfCertRaw)
	if err != nil {
		return nil, fmt.Errorf("failed to parse new certificate: %w", err)
	}
	if _, err := newSelfCert.Verify(x509.VerifyOptions{
		Roots: roots,
		KeyUsages: []x509.ExtKeyUsage{
			x509.ExtKeyUsageClientAuth,
		}}); err != nil {
		return nil, fmt.Errorf("failed to verify new certificate: %w", err)
	}
	result := &BootstrapInfo{
		CACert:       bootStrap.CACert,
		ExtraCACerts: slices.Clone(bootStrap.ExtraCACerts),
		PeerCert:     bootStrap.PeerCert,
		SelfCert:     newSelfCertRaw,
		PrivateKey:   newPriv,
	}
	return result, nil
}

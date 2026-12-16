package ca

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// A CA pin names a root CA by its public key: the SHA-256 of the certificate's
// DER SubjectPublicKeyInfo, written "sha256:<hex>" (the form of kubeadm's
// --discovery-token-ca-cert-hash; RFC 7469 hashes the same bytes). Hashing the key
// rather than the certificate keeps a pin valid across a re-issue of the CA
// certificate with the same key.
const caPinPrefix = "sha256:"

// ErrCAPinMismatch is returned by a bootstrap whose peer presented a CA that no
// given pin names.
var ErrCAPinMismatch = errors.New("CA public key does not match any CA pin")

// ErrCAPinRequired is returned by a bootstrap that requires a pin but has none.
var ErrCAPinRequired = errors.New("a CA pin is required to bootstrap but none was given")

// CAPin returns the pin of the CA certificate certDER.
func CAPin(certDER []byte) (string, error) {
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return "", fmt.Errorf("parse CA certificate: %w", err)
	}
	return caPinOf(cert), nil
}

func caPinOf(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return caPinPrefix + hex.EncodeToString(sum[:])
}

// CAPinPolicy is what a bootstrapping client checks the CA the peer presents
// against. With Pins, the CA's public key must match one of them (several are
// accepted so that a root CA rollover can hand out the old and the new pin). With
// none, the client trusts the presented CA on first use, unless Require is set.
type CAPinPolicy struct {
	Pins    [][sha256.Size]byte
	Require bool
}

// ParseCAPin parses one "sha256:<hex>" pin.
func ParseCAPin(s string) ([sha256.Size]byte, error) {
	var pin [sha256.Size]byte
	h, ok := strings.CutPrefix(strings.TrimSpace(s), caPinPrefix)
	if !ok {
		return pin, fmt.Errorf("CA pin %q: want %s<hex>", s, caPinPrefix)
	}
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != sha256.Size {
		return pin, fmt.Errorf("CA pin %q: want %d hex-encoded bytes after %s", s, sha256.Size, caPinPrefix)
	}
	copy(pin[:], b)
	return pin, nil
}

// ParseCAPinPolicy reads pins from text: separated by whitespace or commas, with
// '#' starting a comment that runs to the end of the line. That is the content of
// a <data>/bootstrap.<role>.ca-pin file.
func ParseCAPinPolicy(text string, require bool) (CAPinPolicy, error) {
	p := CAPinPolicy{Require: require}
	for line := range strings.Lines(text) {
		line, _, _ = strings.Cut(line, "#")
		for _, f := range strings.FieldsFunc(line, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\r' || r == '\n' }) {
			pin, err := ParseCAPin(f)
			if err != nil {
				return CAPinPolicy{}, err
			}
			p.Pins = append(p.Pins, pin)
		}
	}
	return p, nil
}

// checkBeforeConnect refuses a bootstrap that cannot pass, before the token is sent.
func (p CAPinPolicy) checkBeforeConnect() error {
	if p.Require && len(p.Pins) == 0 {
		return ErrCAPinRequired
	}
	return nil
}

// check verifies the CA certificate the peer presented against the policy.
func (p CAPinPolicy) check(cert *x509.Certificate) error {
	if len(p.Pins) == 0 {
		if p.Require {
			return ErrCAPinRequired
		}
		return nil
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	for _, pin := range p.Pins {
		if bytes.Equal(pin[:], sum[:]) {
			return nil
		}
	}
	return fmt.Errorf("%w: the peer presented %s", ErrCAPinMismatch, caPinOf(cert))
}

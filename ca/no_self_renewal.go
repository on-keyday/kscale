package ca

import (
	"crypto/x509"
	"errors"
	"fmt"

	pbca "github.com/on-keyday/kscale/protobuf/proto/ca"
)

// The mark of a certificate that may not renew itself (CA.NoSelfRenewal).
//
// The rule alone lives in the control plane that runs. One from before the rule, back after
// a rollback, would renew the certificate for whoever holds a copy, again and again, and
// would not revoke it when what it was issued for is gone. So the certificate says it
// itself, in a way that such a control plane refuses: as a second organizational unit. Every
// version has refused a certificate that does not have exactly one (the app), for a
// connection as for a renewal.
//
// In return this control plane accepts a certificate the rule applies to only with the mark.
// One without it was issued, or has renewed itself, under a control plane that did not mark
// them.
const noSelfRenewalMark = "no-self-renewal"

func (ca *CA) noSelfRenewal(app, commonName string) bool {
	return ca.NoSelfRenewal != nil && ca.NoSelfRenewal(app, commonName)
}

// certApp returns the app cert was issued for, and whether it has the mark. The units are a
// set: DER sorts them.
func (ca *CA) certApp(cert *x509.Certificate) (app string, marked bool, _ error) {
	var apps []string
	for _, u := range cert.Subject.OrganizationalUnit {
		if u == noSelfRenewalMark {
			marked = true
		} else {
			apps = append(apps, u)
		}
	}
	if len(apps) != 1 {
		return "", marked, refuse(pbca.HandshakeRejectCode_REJECT_USAGE_MISMATCH, errors.New("certificate organization is invalid"))
	}
	if !marked && ca.noSelfRenewal(apps[0], cert.Subject.CommonName) {
		return "", false, refuse(pbca.HandshakeRejectCode_REJECT_CERT_NOT_CURRENT,
			fmt.Errorf("the certificate of %q is from a control plane that let it renew itself; the next one the control plane issues for it is accepted", cert.Subject.CommonName))
	}
	return apps[0], marked, nil
}

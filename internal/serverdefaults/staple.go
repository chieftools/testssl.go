// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package serverdefaults

import (
	"bytes"
	"crypto/x509"

	"golang.org/x/crypto/ocsp"

	"github.com/chieftools/testssl.go/internal/model"
)

var (
	// the DER of the OID of SCTs in an OCSP response, 1.3.6.1.4.1.11129.2.4.5, which certificate_transparency
	// looks for in the stapled response
	oidOCSPSCTDER = []byte{0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x05}
	// check_revocation_ocsp runs `openssl ocsp` on a stapled response only if it holds the OID of SHA-1 or
	// SHA-256, the hash of its CertID
	oidSHA1DER   = []byte{0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a}
	oidSHA256DER = []byte{0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01}
)

// stapleVerdict is check_revocation_ocsp on a successful stapled response: nil when testssl.sh doesn't check
// it (no root store verified the chain, or the server sent no certificate of the issuer), otherwise the
// cert_ocspRevoked finding. testssl.sh verifies the response with `openssl ocsp -issuer -verify_other`.
func stapleVerdict(leaf *x509.Certificate, intermediates []*x509.Certificate, der []byte, goodBundle bool) *model.Verdict {
	if !goodBundle {
		return nil
	}
	var issuer *x509.Certificate
	for _, ic := range intermediates {
		if bytes.Equal(ic.RawSubject, leaf.RawIssuer) {
			issuer = ic
			break
		}
	}
	if issuer == nil {
		return nil
	}
	if !bytes.Contains(der, oidSHA1DER) && !bytes.Contains(der, oidSHA256DER) {
		return &model.Verdict{Severity: "WARN", Finding: "empty ocsp response"}
	}
	resp, err := ocsp.ParseResponseForCert(der, leaf, issuer)
	if err != nil {
		return &model.Verdict{Severity: "WARN", Finding: "unable to verify response"}
	}
	switch resp.Status {
	case ocsp.Good:
		return &model.Verdict{Severity: "OK", Finding: "not revoked"}
	case ocsp.Revoked:
		return &model.Verdict{Severity: "CRITICAL", Finding: "revoked"}
	}
	return &model.Verdict{Severity: "WARN", Finding: "unknown"}
}

// IdentityOf is what compare_server_name_to_cert reads from a certificate, as the model keeps it for the
// certificate sent without SNI; nil if the certificate can't be parsed.
func IdentityOf(der []byte) *model.Identity {
	c, err := parse(der)
	if err != nil {
		return nil
	}
	id := c.identity()
	return &model.Identity{CNs: id.cns, DNSNames: id.dns, IPs: id.ips}
}

// NameMatches is compare_server_name_to_cert: the certificate is valid for host.
func NameMatches(host string, der []byte) bool {
	c, err := parse(der)
	if err != nil {
		return false
	}
	ret, _ := compareName(host, c.identity())
	return ret%128 != 0
}

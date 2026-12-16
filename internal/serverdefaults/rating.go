// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package serverdefaults

import (
	"github.com/chieftools/testssl.go/internal/model"
)

// Cap is a grade cap certificate_info sets (set_grade_cap).
type Cap struct {
	Grade, Reason string
}

// CertRating is what a certificate contributes to the rating.
type CertRating struct {
	// KeyAlgo and KeyBits go to set_key_str_score; KeyAlgo is "" when testssl.sh doesn't score the key.
	KeyAlgo string
	KeyBits int
	// Caps in the order certificate_info sets them.
	Caps []Cap
}

// Rating returns what each certificate contributes to the rating, in certificate order. It runs the same
// code as the findings, so the rating and the server defaults section can't disagree.
func Rating(s *model.Server) []CertRating {
	out := make([]CertRating, len(s.Certs))
	for i := range s.Certs {
		certInfo(s, &s.Certs[i], i+1, len(s.Certs), DefaultOptions(), &out[i])
	}
	return out
}

// RSAFingerprint is RSA_CERT_FINGERPRINT_SHA2: the SHA256 fingerprint of the first certificate with an RSA
// key, "" when there is none.
func RSAFingerprint(s *model.Server) string {
	for _, mc := range s.Certs {
		if c, err := parse(mc.DER); err == nil {
			if algo, _, _ := c.key(); algo == "RSA" {
				return fingerprint(mc.DER, "sha256")
			}
		}
	}
	return ""
}

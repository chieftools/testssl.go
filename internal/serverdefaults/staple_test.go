// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package serverdefaults

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"

	"github.com/chieftools/testssl.go/internal/testcert"
)

func TestStapleVerdict(t *testing.T) {
	now := time.Now()
	ca := testcert.NewCA(t, pkix.Name{CommonName: "Test CA"}, now)
	tmpl := testcert.Leaf("example.com", now.Add(-time.Hour), now.Add(time.Hour))
	tmpl.SerialNumber = big.NewInt(7)
	leaf, err := x509.ParseCertificate(ca.Issue(t, tmpl, testcert.ECKey(t)))
	if err != nil {
		t.Fatal(err)
	}
	response := func(status int, signedByCA bool) []byte {
		key := ca.Key
		if !signedByCA {
			key = testcert.ECKey(t)
		}
		der, err := ocsp.CreateResponse(ca.Cert, ca.Cert, ocsp.Response{Status: status, SerialNumber: leaf.SerialNumber,
			ThisUpdate: now.Add(-time.Hour), NextUpdate: now.Add(time.Hour), RevokedAt: now.Add(-time.Minute)}, key)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	chain := []*x509.Certificate{ca.Cert}
	for _, tc := range []struct {
		name          string
		der           []byte
		intermediates []*x509.Certificate
		good          bool
		want          string
	}{
		{"good", response(ocsp.Good, true), chain, true, "OK not revoked"},
		{"revoked", response(ocsp.Revoked, true), chain, true, "CRITICAL revoked"},
		{"unknown", response(ocsp.Unknown, true), chain, true, "WARN unknown"},
		{"bad signature", response(ocsp.Good, false), chain, true, "WARN unable to verify response"},
		{"chain not trusted", response(ocsp.Good, true), chain, false, ""},
		{"issuer not sent", response(ocsp.Good, true), nil, true, ""},
	} {
		v := stapleVerdict(leaf, tc.intermediates, tc.der, tc.good)
		got := ""
		if v != nil {
			got = v.Severity + " " + v.Finding
		}
		if got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

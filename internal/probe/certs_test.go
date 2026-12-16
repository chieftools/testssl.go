// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package probe

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"

	"github.com/chieftools/testssl.go/internal/model"
	"github.com/chieftools/testssl.go/internal/ossl"
	"github.com/chieftools/testssl.go/internal/testcert"
)

func TestCertsGoServer(t *testing.T) {
	now := time.Now()
	ca := testcert.NewCA(t, pkix.Name{CommonName: "Test CA"}, now)
	issue := func(serial int64, key crypto.Signer) ([]byte, []byte) {
		tmpl := testcert.Leaf("example.com", now.Add(-time.Hour), now.Add(time.Hour))
		tmpl.SerialNumber = big.NewInt(serial)
		der := ca.Issue(t, tmpl, key)
		staple, err := ocsp.CreateResponse(ca.Cert, ca.Cert, ocsp.Response{Status: ocsp.Good, SerialNumber: tmpl.SerialNumber,
			ThisUpdate: now.Add(-time.Hour), NextUpdate: now.Add(time.Hour)}, ca.Key)
		if err != nil {
			t.Fatal(err)
		}
		return der, staple
	}
	rsaKey, ecKey := testcert.RSAKey(t, 2048), testcert.ECKey(t)
	rsaDER, rsaStaple := issue(2, rsaKey)
	ecDER, ecStaple := issue(3, ecKey)
	addr := goServer(t, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{
		{Certificate: [][]byte{rsaDER, ca.Cert.Raw}, PrivateKey: rsaKey, OCSPStaple: rsaStaple, SignedCertificateTimestamps: [][]byte{{1, 2, 3}}},
		{Certificate: [][]byte{ecDER, ca.Cert.Raw}, PrivateKey: ecKey, OCSPStaple: ecStaple},
	}})

	d := NewDialer()
	d.Timeout = 5 * time.Second
	sc := &Scan{D: d, Target: Target{Addr: addr, SNI: "example.com"}, OpenSSL: ossl.OpenSSL35}
	s := &model.Server{}
	if err := sc.Ciphers(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	before := d.Conns()
	if err := sc.Certs(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d connections for the certificates", d.Conns()-before)

	// TLS 1.2 with RSA suites finds the RSA certificate first, then the ECDSA suites the other
	if len(s.Certs) != 2 || !bytes.Equal(s.Certs[0].DER, rsaDER) || !bytes.Equal(s.Certs[1].DER, ecDER) {
		t.Fatalf("%d certificates, want the RSA and the ECDSA one", len(s.Certs))
	}
	for i, staple := range [][]byte{rsaStaple, ecStaple} {
		c := s.Certs[i]
		if c.Staple != "successful" || !bytes.Equal(c.StapleDER, staple) || len(c.Intermediates) != 1 || c.NoSNI {
			t.Errorf("certificate %d: staple %q (%d bytes), %d intermediates, no SNI %v", i+1, c.Staple, len(c.StapleDER), len(c.Intermediates), c.NoSNI)
		}
	}
	// with two certificates, one handshake each asks for SCTs; only the RSA certificate has them
	if s.Certs[0].CTSource != "TLS extension" || s.Certs[1].CTSource != "" {
		t.Errorf("SCTs from %q and %q", s.Certs[0].CTSource, s.Certs[1].CTSource)
	}
	if s.NoSNICert == nil || len(s.NoSNICert.CNs) != 1 || s.NoSNICert.CNs[0] != "example.com" {
		t.Errorf("certificate without SNI %+v", s.NoSNICert)
	}
	if !s.SessionTicket || s.TicketLifetime != 7*24*3600 {
		t.Errorf("session ticket %v, lifetime %d", s.SessionTicket, s.TicketLifetime)
	}
}

func TestStapleStatus(t *testing.T) {
	now := time.Now()
	ca := testcert.NewCA(t, pkix.Name{CommonName: "Test CA"}, now)
	good, err := ocsp.CreateResponse(ca.Cert, ca.Cert, ocsp.Response{Status: ocsp.Good, SerialNumber: big.NewInt(2),
		ThisUpdate: now, NextUpdate: now.Add(time.Hour)}, ca.Key)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		der  []byte
		want string
	}{{good, "successful"}, {ocsp.UnauthorizedErrorResponse, "error: unauthorized"}, {ocsp.TryLaterErrorResponse, "error: trylater"}} {
		if got := stapleStatus(tc.der); got != tc.want {
			t.Errorf("got %q, want %q", got, tc.want)
		}
	}
}

package serverdefaults

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/chieftools/testssl.go/internal/model"
)

var now = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

var certChief = Options{DaysWarn1: 14, DaysWarn2: 7, DaysValidShortLived: 10}

type issuer struct {
	cert *x509.Certificate
	key  crypto.Signer
}

func newCA(t *testing.T, name pkix.Name) issuer {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: name, NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(3650 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, SubjectKeyId: []byte{1, 2, 3},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return issuer{c, key}
}

func issue(t *testing.T, ca issuer, tmpl *x509.Certificate, key crypto.Signer) []byte {
	t.Helper()
	if tmpl.SerialNumber == nil {
		tmpl.SerialNumber = new(big.Int).SetBytes([]byte{0x05, 0x2d, 0xa5, 0x27, 0x29, 0x44, 0xff, 0xa1, 0x69, 0x27, 0x8a, 0x51, 0xf0, 0x0a, 0x10, 0xa2})
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, key.Public(), ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func testCA(t *testing.T) issuer {
	return newCA(t, pkix.Name{Country: []string{"NL"}, Organization: []string{"Test Org"}, CommonName: "Test CA"})
}

func leafTemplate() *x509.Certificate {
	return &x509.Certificate{
		Subject:   pkix.Name{CommonName: "example.com"},
		DNSNames:  []string{"example.com", "*.example.com"},
		NotBefore: now.Add(-50 * 24 * time.Hour), NotAfter: now.Add(40*24*time.Hour + time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
}

func server() *model.Server {
	s := &model.Server{
		Protocols: map[model.Protocol]model.Offer{model.TLS12: model.Offered, model.TLS13: model.Offered},
		Service:   "HTTP", Hostname: "www.example.com", ScanTime: now,
		Extensions:    []string{"server name/#0", "extended main secret/#23", "session ticket/#35"},
		SessionTicket: true, TicketLifetime: 7200, SessionIDs: true, CertCompression: "none", ClientAuth: "none",
		Probes: map[string]model.Verdict{
			"sessionresumption_ticket": {Severity: "INFO", Finding: "supported"},
			"sessionresumption_ID":     {Severity: "INFO", Finding: "not supported"},
			"early_data":               {Severity: "OK", Finding: "No early data"},
			"TLS_timestamp":            {Severity: "INFO", Finding: "random"},
		},
	}
	for _, p := range model.Protocols {
		if _, ok := s.Protocols[p]; !ok {
			s.Protocols[p] = model.NotOffered
		}
	}
	s.Ciphers = []model.OfferedCipher{{Protocol: model.TLS12, Code: "c02b"}, {Protocol: model.TLS13, Code: "1301"}}
	return s
}

// check compares findings with want, "ID": "SEVERITY text"; "-" means no such finding.
func check(t *testing.T, s *model.Server, want map[string]string) {
	t.Helper()
	got := map[string]string{}
	for _, f := range Findings(s, certChief) {
		if _, dup := got[f.ID]; dup {
			got[f.ID] += " | " + f.Severity + " " + f.Finding
		} else {
			got[f.ID] = f.Severity + " " + f.Finding
		}
	}
	for id, w := range want {
		g, ok := got[id]
		switch {
		case w == "-" && ok:
			t.Errorf("%s: want none, got %q", id, g)
		case w != "-" && g != w:
			t.Errorf("%s: got %q, want %q", id, g, w)
		}
	}
}

func TestSessionAndClientAuth(t *testing.T) {
	s := server()
	check(t, s, map[string]string{
		"TLS_extensions":          "INFO 'server name/#0' 'extended main secret/#23' 'session ticket/#35'",
		"TLS_misses_extension_23": "INFO Extended main secret extension detected",
		"TLS_session_ticket":      "INFO valid for 7200 seconds only (<daily)",
		"SSL_sessionID_support":   "INFO yes",
		"sessionresumption_ID":    "INFO not supported",
		"certificate_compression": "INFO none",
		"cert_numbers":            "INFO 0",
		"scanProblem":             "WARN Client problem: No server certificate could be retrieved. Thus we can't continue with 'server defaults'.",
	})

	s.Extensions = s.Extensions[:1]
	s.TicketLifetime = 100800
	s.SessionIDs = false
	s.Protocols[model.TLS13] = model.NotOffered
	s.ClientAuth = "optional"
	s.ClientAuthCAs = []string{"CN=A", "CN=B"}
	check(t, s, map[string]string{
		"TLS_misses_extension_23": "MEDIUM No extended main secret extension, violates RFC 7627/9325 & may cause connection problems",
		"TLS_session_ticket":      "LOW valid for 100800 seconds (>daily)",
		"sessionresumption_ID":    "INFO No Session ID, no resumption",
		"early_data":              "OK No early data: no session SSL ID",
		"certificate_compression": "-",
		"cert_compression":        "INFO N/A", // testssl.sh's ID for this branch
		"clientAuth":              "INFO optional",
		"clientAuth_CA_list #1":   "INFO CN=A",
		"clientAuth_CA_list #2":   "INFO CN=B",
	})
}

func TestCertificate(t *testing.T) {
	ca := testCA(t)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	s := server()
	s.Certs = []model.Cert{{DER: issue(t, ca, leafTemplate(), key)}}
	check(t, s, map[string]string{
		"cert_numbers":            "INFO 1",
		"cert_signatureAlgorithm": "OK ECDSA with SHA256",
		"cert_keySize":            "OK EC 256 bits (curve P-256)",
		"cert_keyUsage":           "INFO Digital Signature",
		"cert_extKeyUsage":        "INFO TLS Web Server Authentication",
		"cert_serialNumber":       "INFO 052DA5272944FFA169278A51F00A10A2",
		"cert_serialNumberLen":    "INFO 16",
		"cert_commonName":         "OK example.com",
		// no certificate without SNI, and the certificate is signed with ECDSA
		"cert_commonName_wo_SNI":      "INFO request w/o SNI didn't succeed, usual for EC certificates",
		"cert_subjectAltName":         "INFO example.com *.example.com",
		"cert_trust":                  "OK Ok via SAN wildcard (SNI mandatory)",
		"cert_trust_wildcard":         "LOW trust is via wildcard",
		"cert_chain_of_trust":         "CRITICAL failed (chain incomplete).",
		"cert_certificatePolicies_EV": "INFO no",
		"cert_expirationStatus":       "OK 40 >= 14 days",
		"cert_notBefore":              "INFO 2026-10-17 12:00",
		"cert_extlifeSpan":            "OK certificate has no extended life time according to browser forum",
		"cert_eTLS":                   "INFO not present",
		"cert_crlDistributionPoints":  "INFO --",
		"cert_ocspURL":                "INFO --",
		"cert_revocation":             "HIGH Neither CRL nor OCSP URI provided",
		"OCSP_stapling":               "INFO not offered",
		"cert_mustStapleExtension":    "INFO --",
		"DNS_CAArecord":               "INFO not checked IP address scan, no domain to query",
		"certificate_transparency":    "INFO --",
		"certs_countServer":           "INFO 1",
		"certs_list_ordering_problem": "INFO no",
		"cert_caIssuers":              "INFO Test CA (Test Org from NL)",
		"intermediate_cert_badOCSP":   "OK intermediate certificate(s) is/are ok",
	})

	// the same certificate without SNI: same CN and names
	s.NoSNICert = &model.Identity{CNs: []string{"example.com"}, DNSNames: []string{"example.com", "*.example.com"}}
	check(t, s, map[string]string{
		"cert_commonName_wo_SNI": "INFO example.com",
		"cert_trust":             "OK Ok via SAN wildcard (same w/o SNI)",
	})
	// only an exact name for the host: the SAN loop stops before it looks at wildcards
	s.Hostname = "example.com"
	s.NoSNICert = nil
	check(t, s, map[string]string{
		"cert_trust":          "OK Ok via SAN and CN (SNI mandatory)",
		"cert_trust_wildcard": "-",
	})
}

func TestChain(t *testing.T) {
	ca := testCA(t)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := leafTemplate()
	tmpl.NotAfter = now.Add(-time.Hour) // expired
	tmpl.OCSPServer = []string{"http://ocsp.example.com"}
	tmpl.CRLDistributionPoints = []string{"http://crl1.example.com/a.crl", "http://crl2.example.com/a.crl"}
	s := server()
	// the server sends its self-signed CA along, which no store trusts
	s.Certs = []model.Cert{{DER: issue(t, ca, tmpl, key), Intermediates: [][]byte{ca.cert.Raw}, Staple: "successful",
		StapleRevoked: &model.Verdict{Severity: "OK", Finding: "not revoked"}}}
	check(t, s, map[string]string{
		"cert_chain_of_trust":               "CRITICAL failed (self signed CA in chain).",
		"cert_expirationStatus":             "CRITICAL expired",
		"cert_notAfter":                     "CRITICAL 2026-12-06 11:00",
		"cert_crlDistributionPoints":        "INFO http://crl1.example.com/a.crl http://crl2.example.com/a.crl",
		"cert_ocspURL":                      "INFO http://ocsp.example.com",
		"cert_revocation":                   "-",
		"OCSP_stapling":                     "OK offered",
		"cert_ocspRevoked":                  "OK not revoked",
		"certs_countServer":                 "INFO 2",
		"intermediate_cert_notAfter <#1>":   "OK 2036-12-03 12:00",
		"intermediate_cert_expiration <#1>": "OK ok > 40 days",
		"intermediate_cert_chain <#1>":      "INFO Test CA <-- Test CA",
	})
	if f := findingOf(s, "intermediate_cert <#1>"); !strings.HasPrefix(f, "-----BEGIN CERTIFICATE-----\nMII") || strings.Count(f, "\n") != 2 {
		t.Errorf("intermediate_cert: %q", f)
	}
}

func findingOf(s *model.Server, id string) string {
	for _, f := range Findings(s, certChief) {
		if f.ID == id {
			return f.Finding
		}
	}
	return ""
}

func TestKeyUsageAndLetsEncrypt(t *testing.T) {
	le := newCA(t, pkix.Name{Country: []string{"US"}, Organization: []string{"Let's Encrypt"}, CommonName: "R12"})
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := leafTemplate()
	tmpl.NotAfter = now.Add(5*24*time.Hour + time.Hour)
	s := server()
	s.Ciphers = append(s.Ciphers, model.OfferedCipher{Protocol: model.TLS12, Code: "9c"}) // AES128-GCM-SHA256, RSA key exchange
	s.Certs = []model.Cert{{DER: issue(t, le, tmpl, key)}}
	check(t, s, map[string]string{
		"cert_keySize":  "INFO RSA 2048 bits (exponent is 65537)",
		"cert_keyUsage": "HIGH Certificate incorrectly used for key encipherment: 'Digital Signature'",
		// "EC" comes from the signature, made with the CA's EC key, not from the certificate's RSA key
		"cert_commonName_wo_SNI": "INFO request w/o SNI didn't succeed, usual for EC certificates",
		// Let's Encrypt halves the thresholds to 7 and 3 days
		"cert_expirationStatus": "MEDIUM expires < 7 days (5)",
		"cert_caIssuers":        "INFO R12 (Let's Encrypt from US)",
	})
}

func TestChainNamesWindow(t *testing.T) {
	// an issuer with only a CN: the 7 lines after "Issuer:" reach into the subject
	root := newCA(t, pkix.Name{CommonName: "Root"})
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der := issue(t, root, &x509.Certificate{Subject: pkix.Name{CommonName: "Inter"}, NotBefore: now, NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true}, key)
	c, err := parse(der)
	if err != nil {
		t.Fatal(err)
	}
	if cn, iss := chainNames(c); cn != "Inter" || iss != "Root\nInter" {
		t.Errorf("chainNames = %q, %q", cn, iss)
	}
}

func TestWildcardMatch(t *testing.T) {
	for _, tc := range []struct {
		host, name string
		want       bool
	}{
		{"www.example.com", "*.example.com", true},
		{"example.com", "*.example.com", false},
		{"a.b.example.com", "*.example.com", false},
		{"www.example.com", "w*.example.com", true},
		{"www.example.com", "xn--*.example.com", false},
	} {
		if got := wildcardMatch(tc.host, tc.name); got != tc.want {
			t.Errorf("wildcardMatch(%q, %q) = %v", tc.host, tc.name, got)
		}
	}
}

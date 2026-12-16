// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package rating

import (
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"testing"
	"time"

	"github.com/chieftools/testssl.go/internal/model"
	"github.com/chieftools/testssl.go/internal/report"
	"github.com/chieftools/testssl.go/internal/serverdefaults"
	"github.com/chieftools/testssl.go/internal/testcert"
)

var now = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

// trustedCA makes a CA and makes it the only root store for the test.
func trustedCA(t *testing.T) testcert.CA {
	ca := testcert.NewCA(t, pkix.Name{CommonName: "Test Root"}, now)
	old := serverdefaults.RootStores
	serverdefaults.RootStores = func() []serverdefaults.Store {
		return []serverdefaults.Store{{Name: "Mozilla", Roots: []*x509.Certificate{ca.Cert}}}
	}
	t.Cleanup(func() { serverdefaults.RootStores = old })
	return ca
}

// leaf is a valid certificate for example.com issued by ca.
func leaf(t *testing.T, ca testcert.CA, key crypto.Signer) model.Cert {
	return model.Cert{DER: ca.Issue(t, testcert.Leaf("example.com", now.Add(-30*24*time.Hour), now.Add(60*24*time.Hour)), key)}
}

func modern(t *testing.T) *model.Server {
	return &model.Server{
		Hostname: "example.com", ScanTime: now,
		Protocols: map[model.Protocol]model.Offer{
			model.SSLv2: model.NotOffered, model.SSLv3: model.NotOffered, model.TLS10: model.NotOffered,
			model.TLS11: model.NotOffered, model.TLS12: model.Offered, model.TLS13: model.Offered,
		},
		Ciphers: []model.OfferedCipher{
			{Protocol: model.TLS12, Code: "c02b"}, {Protocol: model.TLS12, Code: "c02c"},
			{Protocol: model.TLS13, Code: "1301"}, {Protocol: model.TLS13, Code: "1302"},
		},
		Certs: []model.Cert{leaf(t, trustedCA(t), testcert.ECKey(t))},
	}
}

func get(t *testing.T, fs []report.Finding, id string) string {
	t.Helper()
	for _, f := range fs {
		if f.ID == id {
			return f.Finding
		}
	}
	t.Fatalf("no %s in %+v", id, fs)
	return ""
}

func TestModernServer(t *testing.T) {
	fs := Rate(modern(t))
	for id, want := range map[string]string{
		"protocol_support_score": "100", "key_exchange_score": "100", "cipher_strength_score": "90",
		"final_score": "96", "overall_grade": "A+",
	} {
		if got := get(t, fs, id); got != want {
			t.Errorf("%s = %s, want %s", id, got, want)
		}
	}
}

func TestLegacyProtocolsCapToB(t *testing.T) {
	s := modern(t)
	s.Protocols[model.TLS10] = model.Offered
	s.Protocols[model.TLS11] = model.Offered
	s.Certs[0] = leaf(t, trustedCA(t), testcert.RSAKey(t, 2048))
	fs := Rate(s)
	if got := get(t, fs, "overall_grade"); got != "B" {
		t.Errorf("grade %s, want B", got)
	}
	// sort -ru puts "TLS 1.1" before "TLS 1.0"
	if get(t, fs, "grade_cap_reason_1") != "Grade capped to B. TLS 1.1 offered" ||
		get(t, fs, "grade_cap_reason_2") != "Grade capped to B. TLS 1.0 offered" {
		t.Errorf("reasons in wrong order: %+v", fs)
	}
	if got := get(t, fs, "protocol_support_score"); got != "95" {
		t.Errorf("protocol score %s, want 95", got)
	}
}

func TestWarningGivesAMinus(t *testing.T) {
	s := modern(t)
	s.HSTS = model.HSTSTooShort
	if got := get(t, Rate(s), "overall_grade"); got != "A-" {
		t.Errorf("grade %s, want A-", got)
	}
}

func TestHardCaps(t *testing.T) {
	s := modern(t)
	// expired, and for another name: M is set before T in testssl.sh, so T wins; the reasons are sorted -ru
	expired := testcert.Leaf("other.example", now.Add(-90*24*time.Hour), now.Add(-24*time.Hour))
	s.Certs[0] = model.Cert{DER: trustedCA(t).Issue(t, expired, testcert.ECKey(t))}
	fs := Rate(s)
	reasons := []string{get(t, fs, "grade_cap_reason_1"), get(t, fs, "grade_cap_reason_2"), get(t, fs, "grade_cap_reason_3")}
	want := []string{"Grade capped to T. Issues with chain of trust (expired)", "Grade capped to T. Certificate expired",
		"Grade capped to M. Domain name mismatch"}
	for i := range want {
		if reasons[i] != want[i] {
			t.Errorf("reason %d = %q, want %q", i+1, reasons[i], want[i])
		}
	}
	if got := get(t, fs, "overall_grade"); got != "T" {
		t.Errorf("grade %s, want T", got)
	}
	if got := get(t, fs, "final_score"); got != "0" {
		t.Errorf("final score %s, want 0", got)
	}
}

func TestDHGroupDoesNotChangeKeyScore(t *testing.T) {
	s := modern(t)
	s.Ciphers = append(s.Ciphers, model.OfferedCipher{Protocol: model.TLS12, Code: "9f", KxAlgo: "DH", KxBits: 1024})
	if got := get(t, Rate(s), "key_exchange_score"); got != "100" {
		t.Errorf("key exchange score %s, want 100 (testssl.sh ignores the DH group)", got)
	}
}

func TestExportCap(t *testing.T) {
	s := modern(t)
	s.Protocols[model.TLS10] = model.Offered
	s.Ciphers = append(s.Ciphers, model.OfferedCipher{Protocol: model.TLS10, Code: "03"}) // EXP-RC4-MD5
	if got := get(t, Rate(s), "overall_grade"); got != "F" {
		t.Errorf("grade with an export cipher = %s, want F", got)
	}
}

func TestCertificateCaps(t *testing.T) {
	// a 1024 bit RSA key: key exchange score 80, capped to B
	s := modern(t)
	s.Certs[0] = leaf(t, trustedCA(t), testcert.RSAKey(t, 1024))
	fs := Rate(s)
	if got := get(t, fs, "key_exchange_score"); got != "80" {
		t.Errorf("key exchange score %s, want 80", got)
	}
	if got := get(t, fs, "overall_grade"); got != "B" {
		t.Errorf("grade %s, want B", got)
	}

	// the intermediate isn't sent: chain incomplete caps to B
	s = modern(t)
	root := trustedCA(t)
	inter := testcert.NewCA(t, pkix.Name{CommonName: "Test Intermediate"}, now)
	inter.Cert, _ = x509.ParseCertificate(root.Issue(t, inter.Cert, inter.Key))
	s.Certs[0] = leaf(t, inter, testcert.ECKey(t))
	fs = Rate(s)
	if got := get(t, fs, "grade_cap_reason_1"); got != "Grade capped to B. Issues with chain of trust (chain incomplete)" {
		t.Errorf("reason %q", got)
	}

	// sent with the intermediate it is trusted
	s.Certs[0].Intermediates = [][]byte{inter.Cert.Raw}
	if got := get(t, Rate(s), "overall_grade"); got != "A+" {
		t.Errorf("grade with the chain sent %s, want A+", got)
	}

	// an unknown CA without its chain is "chain incomplete" too (OpenSSL error 20), as in testssl.sh
	s = modern(t)
	s.Certs[0] = leaf(t, testcert.NewCA(t, pkix.Name{CommonName: "Unknown"}, now), testcert.ECKey(t))
	if got := get(t, Rate(s), "overall_grade"); got != "B" {
		t.Errorf("grade with an unknown CA %s, want B", got)
	}

	// self-signed (error 18): T
	key := testcert.ECKey(t)
	tmpl := testcert.Leaf("example.com", now.Add(-time.Hour), now.Add(time.Hour))
	s.Certs[0] = model.Cert{DER: testcert.CA{Cert: tmpl, Key: key}.Issue(t, tmpl, key)}
	fs = Rate(s)
	if got := get(t, fs, "grade_cap_reason_1"); got != "Grade capped to T. Issues with chain of trust (self signed)" {
		t.Errorf("self-signed reason %q", got)
	}
}

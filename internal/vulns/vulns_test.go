// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package vulns

import (
	"crypto"
	"crypto/sha256"
	"crypto/x509/pkix"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/chieftools/testssl.go/internal/model"
	"github.com/chieftools/testssl.go/internal/report"
	"github.com/chieftools/testssl.go/internal/testcert"
)

func cert(t *testing.T, key crypto.Signer) model.Cert {
	now := time.Now()
	ca := testcert.NewCA(t, pkix.Name{CommonName: "Test CA"}, now)
	return model.Cert{DER: ca.Issue(t, testcert.Leaf("example.com", now.Add(-time.Hour), now.Add(time.Hour)), key)}
}

func sha256Hex(der []byte) string { return fmt.Sprintf("%X", sha256.Sum256(der)) }

func protocols(offered ...model.Protocol) map[model.Protocol]model.Offer {
	m := map[model.Protocol]model.Offer{}
	for _, p := range model.Protocols {
		m[p] = model.NotOffered
	}
	for _, p := range offered {
		m[p] = model.Offered
	}
	return m
}

func offer(p model.Protocol, codes ...string) []model.OfferedCipher {
	var out []model.OfferedCipher
	for _, c := range codes {
		out = append(out, model.OfferedCipher{Protocol: p, Code: c})
	}
	return out
}

// legacy is a server from 2010: SSLv2 to TLS 1.0, RC4, 3DES, export ciphers, no cipher order.
func legacy(t *testing.T) *model.Server {
	s := &model.Server{
		Service:     "HTTP",
		Port:        443,
		Protocols:   protocols(model.SSLv2, model.SSLv3, model.TLS10),
		Order:       map[model.Protocol]model.CipherOrder{model.SSLv3: model.OrderClient, model.TLS10: model.OrderClient},
		Certs:       []model.Cert{cert(t, testcert.RSAKey(t, 1024))},
		Extensions:  []string{"renegotiation info/#65281", "session ticket/#35"},
		HTTPHeaders: true,
		HTTPServer:  "Server: Apache/2.2.3 (CentOS)",
	}
	s.Ciphers = append(s.Ciphers, offer(model.SSLv2, "010080", "0700c0")...)
	s.Ciphers = append(s.Ciphers, offer(model.SSLv3, "05", "0a", "2f")...)
	s.Ciphers = append(s.Ciphers, offer(model.TLS10, "35", "2f", "0a", "05", "03")...)
	return s
}

// modern is a TLS 1.2 + 1.3 server with ECDHE AEAD ciphers only.
func modern(t *testing.T) *model.Server {
	s := &model.Server{
		Service:    "HTTP",
		Port:       443,
		Protocols:  protocols(model.TLS12, model.TLS13),
		Order:      map[model.Protocol]model.CipherOrder{model.TLS12: model.OrderServer},
		Certs:      []model.Cert{cert(t, testcert.ECKey(t))},
		Extensions: []string{"server name/#0", "EC point formats/#11", "session ticket/#35"},
	}
	s.Ciphers = append(s.Ciphers, offer(model.TLS12, "c02b", "c02f", "cca9")...)
	s.Ciphers = append(s.Ciphers, offer(model.TLS13, "1301", "1302", "1303")...)
	return s
}

func byID(fs []report.Finding) map[string]report.Finding {
	m := map[string]report.Finding{}
	for _, f := range fs {
		m[f.ID] = f
	}
	return m
}

func expect(t *testing.T, fs []report.Finding, want map[string]string) {
	t.Helper()
	got := byID(fs)
	for id, w := range want {
		sev, text, _ := strings.Cut(w, " ")
		f, ok := got[id]
		switch {
		case !ok && w == "":
		case !ok:
			t.Errorf("%s: missing, want %s", id, w)
		case w == "":
			t.Errorf("%s: want none, got %s %q", id, f.Severity, f.Finding)
		case f.Severity != sev || f.Finding != text:
			t.Errorf("%s: got %s %q, want %s %q", id, f.Severity, f.Finding, sev, text)
		}
	}
}

func TestLegacyServer(t *testing.T) {
	s := legacy(t)
	fs := Findings(s)
	expect(t, fs, map[string]string{
		"heartbleed":     "OK not vulnerable, no heartbeat extension",
		"POODLE_SSL":     "HIGH VULNERABLE, uses SSLv3+CBC",
		"SWEET32":        "LOW uses 64 bit block ciphers for SSLv2 and above",
		"FREAK":          "CRITICAL VULNERABLE, uses EXPORT RSA ciphers",
		"DROWN":          "CRITICAL VULNERABLE, SSLv2 offered with 2 ciphers. Make sure you don't use this certificate elsewhere, see " + censys + sha256Hex(s.Certs[0].DER),
		"DROWN_hint":     "",
		"LOGJAM":         "OK not vulnerable, no DH EXPORT ciphers,",
		"BEAST_CBC_SSL3": "MEDIUM AES128-SHA DES-CBC3-SHA",
		// no cipher order: testssl.sh's offer, in cipher-mapping.txt order, decides
		"BEAST_CBC_TLS1": "MEDIUM AES256-SHA AES128-SHA DES-CBC3-SHA",
		"BEAST":          "MEDIUM VULNERABLE -- and no higher protocols as mitigation supported",
		"LUCKY13":        "LOW potentially vulnerable, uses TLS CBC ciphers",
		"winshock":       "OK not vulnerable - doesn't seem to be IIS 8.x",
		"RC4":            "HIGH VULNERABLE, Detected ciphers: RC4-SHA RC4-MD5 EXP-RC4-MD5",
	})
	// TLS 1.0 and SSLv3: the fallback needs a probe, and no probe result means no finding
	expect(t, fs, map[string]string{"fallback_SCSV": ""})
	needs := strings.Join(Needs(s), " ")
	if want := "CCS ticketbleed opossum ROBOT secure_renego secure_client_renego CRIME_TLS BREACH fallback_SCSV"; needs != want {
		t.Errorf("Needs = %s, want %s", needs, want)
	}
	s.Probes = map[string]model.Verdict{"fallback_SCSV": {Severity: "HIGH", Finding: "NOT supported and vulnerable to POODLE SSL"}}
	expect(t, Findings(s), map[string]string{"fallback_SCSV": "HIGH NOT supported and vulnerable to POODLE SSL"})
}

func TestServerOrderBEAST(t *testing.T) {
	s := legacy(t)
	s.Protocols[model.TLS12] = model.Offered
	s.Order[model.TLS10] = model.OrderServer
	expect(t, Findings(s), map[string]string{
		"BEAST_CBC_TLS1": "MEDIUM AES256-SHA AES128-SHA DES-CBC3-SHA",
		"BEAST":          "LOW VULNERABLE -- but also supports higher protocols  TLSv1.2 (likely mitigated)",
	})
	s.Ciphers = append(offer(model.TLS10, "0a", "2f"), s.CiphersFor(model.SSLv3)...)
	expect(t, Findings(s), map[string]string{"BEAST_CBC_TLS1": "MEDIUM DES-CBC3-SHA AES128-SHA"})
}

func TestSizeLimitBEAST(t *testing.T) {
	// run_beast offers the SRP CBC suites only to servers without the 128 cipher limit
	s := legacy(t)
	s.Ciphers = append(offer(model.TLS10, "c01d", "0a"), s.CiphersFor(model.SSLv3)...)
	expect(t, Findings(s), map[string]string{"BEAST_CBC_TLS1": "MEDIUM SRP-AES-128-CBC-SHA DES-CBC3-SHA"})
	s.SizeLimitBug = true
	expect(t, Findings(s), map[string]string{"BEAST_CBC_TLS1": "MEDIUM DES-CBC3-SHA"})
}

func TestModernServer(t *testing.T) {
	s := modern(t)
	fs := Findings(s)
	expect(t, fs, map[string]string{
		"heartbleed":           "OK not vulnerable, no heartbeat extension",
		"ticketbleed":          "",
		"ROBOT":                "OK not vulnerable, no RSA key transport cipher",
		"POODLE_SSL":           "OK not vulnerable, no SSLv3",
		"fallback_SCSV":        "OK no protocol below TLS 1.2 offered",
		"SWEET32":              "OK not vulnerable",
		"FREAK":                "OK not vulnerable",
		"DROWN":                "OK not vulnerable on this host and port",
		"DROWN_hint":           "INFO no RSA certificate, can't be used with SSLv2 elsewhere",
		"LOGJAM":               "OK not vulnerable, no DH EXPORT ciphers,",
		"LOGJAM-common_primes": "OK no DH key with <= TLS 1.2",
		"BEAST":                "OK not vulnerable, no SSL3 or TLS1",
		"LUCKY13":              "OK not vulnerable",
		"winshock":             "OK not vulnerable",
		"RC4":                  "OK not vulnerable",
	})
	if needs := strings.Join(Needs(s), " "); needs != "CCS ticketbleed opossum secure_renego secure_client_renego CRIME_TLS BREACH" {
		t.Errorf("Needs = %s", needs)
	}
	if got := byID(fs)["fallback_SCSV"]; got.CVE != "" || got.CWE != "" {
		t.Errorf("fallback_SCSV has CVE/CWE: %+v", got)
	}
}

func TestDHGroup(t *testing.T) {
	s := modern(t)
	s.Ciphers = append(s.Ciphers, offer(model.TLS12, "9e")...) // DHE-RSA-AES128-GCM-SHA256
	for _, tc := range []struct {
		group string
		bits  int
		want  map[string]string
	}{
		{"RFC7919/ffdhe2048", 2048, map[string]string{"LOGJAM-common_primes": "INFO RFC7919/ffdhe2048"}},
		{"RFC3526/Oakley Group 5", 1536, map[string]string{"LOGJAM-common_primes": "LOW RFC3526/Oakley Group 5"}},
		{"Unknown DH group", 2048, map[string]string{"LOGJAM-common_primes": "OK --"}},
		{"Unknown DH group", 1024, map[string]string{
			"LOGJAM-common_primes": "",
			"LOGJAM":               "MEDIUM no DH EXPORT ciphers, no common prime but Unknown DH group has only 1024 bits,",
		}},
	} {
		s.DHGroupTLS12, s.DHGroupTLS12Bits = tc.group, tc.bits
		expect(t, Findings(s), tc.want)
	}
}

func TestTLS13Only(t *testing.T) {
	s := modern(t)
	s.Protocols[model.TLS12] = model.NotOffered
	s.Ciphers = s.CiphersFor(model.TLS13)
	fs := Findings(s)
	expect(t, fs, map[string]string{
		"heartbleed":    "OK not vulnerable, TLS 1.3-only host",
		"ROBOT":         "OK not vulnerable, TLS 1.3-only hosts have no RSA ciphers",
		"CRIME_TLS":     "OK not vulnerable, no compression in TLS 1.3eonly servers",
		"fallback_SCSV": "OK only TLS 1.3 supported",
		"winshock":      "OK not vulnerable- TLS 1.3-only host",
		"BEAST":         "OK not vulnerable, no SSL3 or TLS1",
	})
	// only the HTTP checks: opossum (plain HTTP on port 80) and BREACH (one HTTPS request)
	if needs := strings.Join(Needs(s), " "); needs != "opossum BREACH" {
		t.Errorf("Needs = %s, want opossum BREACH", needs)
	}
}

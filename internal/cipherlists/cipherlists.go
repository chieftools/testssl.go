// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package cipherlists

import (
	"github.com/chieftools/testssl.go/internal/model"
	"github.com/chieftools/testssl.go/internal/report"
)

// category is one call of sub_cipherlists(): the finding ID suffix, the severity class ($4) and the lists.
type category struct {
	id    string
	class int
	tls   [][]string
	sslv2 []string
	cwe   string
}

func categories(s *model.Server) []category {
	obsoleted := [][]string{obsoletedCiphers}
	if !s.SizeLimitBug {
		obsoleted = append(obsoleted, obsoletedNoSizeLimitBug)
	}
	return []category{
		{"NULL", 1, [][]string{nullCiphers}, nullSSLv2, "CWE-327"},
		{"aNULL", 1, [][]string{anonCiphers}, anonSSLv2, "CWE-327"},
		{"EXPORT", 1, [][]string{expCiphers}, expSSLv2, "CWE-327"},
		{"LOW", 2, [][]string{lowCiphers}, lowSSLv2, "CWE-327"},
		{"3DES_IDEA", 3, [][]string{tdesCiphers}, tdesSSLv2, "CWE-310"},
		{"OBSOLETED", 4, obsoleted, nil, "CWE-310"},
		{"STRONG_NOFS", 6, [][]string{goodCiphers}, nil, ""},
		{"STRONG_FS", 7, [][]string{strongCiphers}, nil, ""},
	}
}

// severities per class of sub_cipherlists(): offered, not offered.
var severities = map[int][2]string{
	1: {"CRITICAL", "OK"},
	2: {"HIGH", "OK"},
	3: {"MEDIUM", "INFO"},
	4: {"LOW", "INFO"},
	6: {"OK", "INFO"},
	7: {"OK", "MEDIUM"},
}

// offered is the test of sub_cipherlists(): testssl.sh offers the list with every protocol the server
// supports, highest first (TLS 1.3 only when the list has TLS 1.3 suites), then with SSLv2. A protocol
// accepts the list when it accepts one of its ciphers.
func offered(s *model.Server, c category) bool {
	tls := map[string]bool{}
	for _, l := range c.tls {
		for _, code := range l {
			tls[code] = true
		}
	}
	sslv2 := map[string]bool{}
	for _, code := range c.sslv2 {
		sslv2[code] = true
	}
	for _, oc := range s.Ciphers {
		if !s.Offers(oc.Protocol) {
			continue
		}
		if oc.Protocol == model.SSLv2 && sslv2[oc.Code] || oc.Protocol != model.SSLv2 && tls[oc.Code] {
			return true
		}
	}
	return false
}

// Offered reports whether the server offers ciphers of the category, by its finding ID suffix ("EXPORT").
func Offered(s *model.Server, id string) bool {
	for _, c := range categories(s) {
		if c.id == id {
			return offered(s, c)
		}
	}
	return false
}

// Findings returns the "ciphers" section in testssl.sh's order.
func Findings(s *model.Server) []report.Finding {
	var out []report.Finding
	for _, c := range categories(s) {
		sev, text := severities[c.class][1], "not offered"
		if offered(s, c) {
			sev, text = severities[c.class][0], "offered"
		}
		out = append(out, report.Finding{ID: "cipherlist_" + c.id, Severity: sev, CWE: c.cwe, Finding: text})
	}
	return out
}

// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package oracle

import (
	"regexp"
	"strings"

	"github.com/chieftools/testssl.go/internal/report"
)

// drift lists finding texts that changed in testssl.sh after Cert Chief's reports were made. Upgrade
// rewrites old reports to the texts of the testssl.sh commit testssl.go follows, so they can still be
// compared. Changes that add or drop findings can't be handled here; compare only newer reports for those
// (corpuscheck -since).
var drift = []struct {
	section, id string // id without " <hostCert#N>" or " <#N>"; "" matches every finding of the section
	old, new    string
	commit      string
}{
	// RFC 9846 alignment: "master secret" became "main secret"
	{"serverDefaults", "TLS_extensions", "'extended master secret/#23'", "'extended main secret/#23'", "bbee7f08"},
	{"serverDefaults", "TLS_misses_extension_23", "Extended master secret", "Extended main secret", "bbee7f08"},
	{"serverDefaults", "TLS_misses_extension_23", "extended master secret", "extended main secret", "bbee7f08"},
	// "Consistency for function ciphers_by_strength()": the final cipher order finding says "server cipher
	// order"; images built before it were still in use in 2026
	{"serverPreferences", "cipher_order", "NOT a cipher order configured", "NOT a server cipher order configured", "78ecf53b"},
	{"serverPreferences", "cipher_order", "not a cipher order for TLS 1.3 configured", "not a server cipher order for TLS 1.3 configured", "78ecf53b"},
	// 45b12961 made the JSON writer escape the backslashes of pem_to_one_line's `\\n`, ecd4e791 turned them
	// into line feeds again
	{"serverDefaults", "cert", `\\n`, "\n", "ecd4e791"},
	{"serverDefaults", "intermediate_cert", `\\n`, "\n", "ecd4e791"},
}

// renames are finding IDs that changed.
var renames = []struct {
	section string
	re      *regexp.Regexp
	to      string
	commit  string
}{
	// "cert_trust <hostCert#2>_wildcard" before
	{"serverDefaults", regexp.MustCompile(`^cert_trust( <hostCert#\d+>)_wildcard$`), "cert_trust_wildcard$1", "36e5d3df"},
}

// Upgrade rewrites a scan result in place to the current texts and IDs, see drift and renames.
func Upgrade(sr *report.ScanResult) {
	for _, r := range renames {
		list := sr.Sections[r.section]
		for i := range list {
			list[i].ID = r.re.ReplaceAllString(list[i].ID, r.to)
		}
	}
	for _, d := range drift {
		list := sr.Sections[d.section]
		for i := range list {
			if base, _, _ := strings.Cut(list[i].ID, " <"); d.id == "" || base == d.id {
				list[i].Finding = strings.ReplaceAll(list[i].Finding, d.old, d.new)
			}
		}
	}
}

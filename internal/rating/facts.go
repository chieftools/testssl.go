// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package rating

import (
	"strings"

	"github.com/chieftools/testssl.go/internal/model"
	"github.com/chieftools/testssl.go/internal/report"
)

// Facts records what the rating takes from the vulnerabilities section: testssl.sh sets the grade caps of
// these checks while it runs them, from the same verdicts the section shows.
func Facts(s *model.Server, vulnerabilities []report.Finding) {
	get := func(id string) (report.Finding, bool) {
		for _, f := range vulnerabilities {
			if f.ID == id {
				return f, true
			}
		}
		return report.Finding{}, false
	}
	vuln := func(id string) bool {
		f, ok := get(id)
		return ok && strings.HasPrefix(f.Finding, "VULNERABLE")
	}
	s.Heartbleed = vuln("heartbleed")
	s.CCSInjection = vuln("CCS")
	s.Ticketbleed = vuln("ticketbleed")
	s.ROBOT = vuln("ROBOT")
	s.CRIME = vuln("CRIME_TLS")
	s.DROWN = vuln("DROWN")
	s.RC4Offered = vuln("RC4")
	s.InsecureRenego = vuln("secure_renego")
	f, ok := get("BEAST")
	s.BEASTUnmitigated = ok && strings.Contains(f.Finding, "no higher protocols as mitigation")
	s.POODLE = vuln("POODLE_SSL")
	if f, ok := get("fallback_SCSV"); ok && strings.Contains(f.Finding, "vulnerable to POODLE SSL") {
		s.POODLE = true
	}
}

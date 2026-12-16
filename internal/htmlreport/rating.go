// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package htmlreport

import (
	"strings"

	"github.com/chieftools/testssl.go/internal/report"
)

func init() {
	sections["rating"] = (*page).rating
}

// run_rating.
func (p *page) rating(sr *report.ScanResult, fs []report.Finding) {
	m := byID(fs)
	p.outln("\n")
	p.headline(" Rating (experimental) ")
	p.ln()
	p.ln()
	p.bold(" Rating specs")
	p.out(" (not complete)  ")
	p.outln(m["rating_spec"].Finding)
	p.bold(" Specification documentation  ")
	p.url(m["rating_doc"].Finding)
	p.ln()
	score := func(label, plain, id string) {
		if f, ok := m[id]; ok {
			p.bold(label)
			p.out(plain)
			p.outln(f.Finding + " (" + m[id+"_weighted"].Finding + ")")
		}
	}
	capped := m["final_score"].Finding == "0" && m["protocol_support_score"].Finding == "0"
	if capped {
		score(" Protocol Support", " (weighted)  ", "protocol_support_score")
		score(" Key Exchange", "     (weighted)  ", "key_exchange_score")
		score(" Cipher Strength", "  (weighted)  ", "cipher_strength_score")
	} else {
		score(" Protocol Support ", "(weighted)  ", "protocol_support_score")
		score(" Key Exchange ", "    (weighted)  ", "key_exchange_score")
		score(" Cipher Strength ", " (weighted)  ", "cipher_strength_score")
	}
	if f, ok := m["final_score"]; ok {
		p.bold(" Final Score                  ")
		p.outln(f.Finding)
	}
	if f, ok := m["overall_grade"]; ok {
		p.bold(" Overall Grade                ")
		if strings.HasPrefix(f.Finding, "A") {
			p.best(f.Finding)
		} else {
			p.severity(f.Severity, f.Finding)
		}
		p.ln()
	}
	reasons, warnings := 0, 0
	for _, f := range fs {
		switch {
		case strings.HasPrefix(f.ID, "grade_cap_reason_"):
			if reasons == 0 {
				p.bold(" Grade cap reasons            ")
				p.outln(alignedMaxWidth(f.Finding, indent30+"  ", termWidth))
			} else {
				p.outln(alignedMaxWidth(indent30+f.Finding, indent30+"  ", termWidth))
			}
			reasons++
		case strings.HasPrefix(f.ID, "grade_cap_warning_"):
			if warnings == 0 {
				p.bold(" Grade warning                ")
				p.medium(f.Finding)
			} else {
				p.medium(indent30 + f.Finding)
			}
			p.ln()
			warnings++
		}
	}
}

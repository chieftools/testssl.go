// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package htmlreport

import (
	"strings"
)

// page collects the HTML the way testssl.sh's html_out does: every pr_* helper wraps its text in the same
// span, out writes the text plainly; all text goes through html_reserved.
type page struct {
	b strings.Builder
}

// reserved is html_reserved.
func reserved(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;").Replace(s)
}

func (p *page) raw(s string)   { p.b.WriteString(s) }
func (p *page) out(s string)   { p.b.WriteString(reserved(s)) }
func (p *page) outln(s string) { p.out(s); p.b.WriteByte('\n') }
func (p *page) ln()            { p.b.WriteByte('\n') }

func (p *page) span(style, s string) {
	p.b.WriteString(`<span style="` + style + `">` + reserved(s) + `</span>`)
}

func (p *page) bold(s string)      { p.span("font-weight:bold;", s) }
func (p *page) boldln(s string)    { p.bold(s); p.ln() }
func (p *page) headline(s string)  { p.span("text-decoration:underline;font-weight:bold;", s) }
func (p *page) reverse(s string)   { p.span("color:white;background-color:black;", s) }
func (p *page) italic(s string)    { p.b.WriteString("<i>" + reserved(s) + "</i>") }
func (p *page) underline(s string) { p.b.WriteString("<u>" + reserved(s) + "</u>") }
func (p *page) warning(s string)   { p.span("color:#cd00cd;", s) }
func (p *page) magenta(s string)   { p.span("color:#be32d0;font-weight:bold;", s) }
func (p *page) litegrey(s string)  { p.span("color:#71767a;", s) }
func (p *page) best(s string)      { p.span("color:#008817;font-weight:bold;", s) }
func (p *page) good(s string)      { p.span("color:#008817;", s) }
func (p *page) low(s string)       { p.span("color:#a86437;", s) }
func (p *page) medium(s string)    { p.span("color:#c05600;", s) }
func (p *page) high(s string)      { p.span("color:#e52207;", s) }
func (p *page) critical(s string)  { p.span("color:#e52207;font-weight:bold;", s) }
func (p *page) cyan(s string)      { p.span("color:#0d7ea2;font-weight:bold;", s) }
func (p *page) litecyan(s string)  { p.span("color:#168092;", s) }

// boldURL is pr_boldurl.
func (p *page) boldURL(url string) {
	p.b.WriteString(`<a href="` + reserved(url) + `" style="font-weight:bold;color:black;text-decoration:none;">` + reserved(url) + `</a>`)
}

// url is pr_url.
func (p *page) url(url string) {
	p.b.WriteString(`<a href="` + reserved(url) + `" style="color:black;text-decoration:none;">` + reserved(url) + `</a>`)
}

// severity writes text in the color of a JSON severity, the closest helper to what testssl.sh used.
func (p *page) severity(sev, text string) {
	switch sev {
	case "OK":
		p.good(text)
	case "LOW":
		p.low(text)
	case "MEDIUM":
		p.medium(text)
	case "HIGH":
		p.high(text)
	case "CRITICAL":
		p.critical(text)
	case "WARN":
		p.warning(text)
	default:
		p.out(text)
	}
}

// pad is printf "%-*s".
func pad(s string, n int) string {
	if len(s) >= n {
		return s
	}
	return s + strings.Repeat(" ", n-len(s))
}

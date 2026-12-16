// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package htmlreport

import (
	"strconv"
	"strings"

	"github.com/chieftools/testssl.go/internal/report"
)

func init() {
	sections["vulnerabilities"] = (*page).vulnerabilities
}

const indent43 = "                                           "

// vulnLabels are the bold label and the plain text after it of each check, in testssl.sh's order.
var vulnLabels = []struct{ id, bold, plain string }{
	{"heartbleed", " Heartbleed", " (CVE-2014-0160)                "},
	{"CCS", " CCS", " (CVE-2014-0224)                       "},
	{"ticketbleed", " Ticketbleed", " (CVE-2016-9244), experimental "},
	{"opossum", " Opossum", " (CVE-2025-49812)                  "},
	{"ROBOT", " ROBOT                                     ", ""},
	{"secure_renego", " Secure Renegotiation (RFC 5746)           ", ""},
	{"secure_client_renego", " Secure Client-Initiated Renegotiation     ", ""},
	{"CRIME_TLS", " CRIME, TLS ", "(CVE-2012-4929)                "},
	{"BREACH", " BREACH", " (CVE-2013-3587)                    "},
	{"POODLE_SSL", " POODLE, SSL", " (CVE-2014-3566)               "},
	{"fallback_SCSV", " TLS_FALLBACK_SCSV", " (RFC 7507)              "},
	{"SWEET32", " SWEET32", " (CVE-2016-2183, CVE-2016-6329)    "},
	{"FREAK", " FREAK", " (CVE-2015-0204)                     "},
	{"DROWN", " DROWN", " (CVE-2016-0800, CVE-2016-0703)      "},
	{"LOGJAM", " LOGJAM", " (CVE-2015-4000), experimental      "},
	{"BEAST", " BEAST", " (CVE-2011-3389)                     "},
	{"LUCKY13", " LUCKY13", " (CVE-2013-0169), experimental     "},
	{"winshock", " Winshock", " (CVE-2014-6321), experimental    "},
	{"RC4", " RC4", " (CVE-2013-2566, CVE-2015-2808)        "},
}

// notVulnGood are the checks that print "not vulnerable (OK)" in good rather than best.
var notVulnGood = map[string]bool{
	"opossum": true, "secure_client_renego": true, "CRIME_TLS": true, "LOGJAM": true, "BEAST": true, "RC4": true,
}

// run_vulnerabilities' checks.
func (p *page) vulnerabilities(sr *report.ScanResult, fs []report.Finding) {
	m := byID(fs)
	p.ln()
	p.headline(" Testing vulnerabilities ")
	p.ln()
	p.ln()
	for _, v := range vulnLabels {
		f, ok := m[v.id]
		if !ok {
			continue
		}
		p.bold(v.bold)
		p.out(v.plain)
		p.vulnerability(v.id, f, m, sr)
		p.ln()
	}
	p.ln()
}

func (p *page) notVulnerable(id string, tls13only bool) {
	if notVulnGood[id] && !tls13only {
		p.good("not vulnerable (OK)")
	} else {
		p.best("not vulnerable (OK)")
	}
}

func (p *page) vulnerability(id string, f report.Finding, m map[string]report.Finding, sr *report.ScanResult) {
	v := f.Finding
	tls13 := strings.Contains(v, "TLS 1.3")
	switch id {
	case "ROBOT":
		if v == "not vulnerable, no RSA key transport cipher" {
			p.best("Server does not support any cipher suites that use RSA key transport")
			return
		}
	case "secure_renego":
		if v == "supported" {
			p.best("supported (OK)")
			return
		}
	case "secure_client_renego":
		if v == "not vulnerable, mitigated" {
			p.good("not vulnerable (OK)")
			p.out(" -- mitigated")
			return
		}
	case "ticketbleed":
		if v == "no session ticket extension" {
			p.best("not vulnerable (OK)")
			p.out(", no session ticket extension")
			return
		}
	case "BREACH":
		switch {
		case strings.HasPrefix(v, "not vulnerable, no gzip/deflate/compress/br HTTP compression"):
			p.good("no gzip/deflate/compress/br HTTP compression (OK) ")
			p.out(` - only supplied "/" tested`)
			return
		case strings.HasPrefix(v, "potentially VULNERABLE, "):
			methods, _, _ := strings.Cut(strings.TrimPrefix(v, "potentially VULNERABLE, "), " HTTP compression detected")
			p.medium(`potentially NOT ok, "` + methods + `" HTTP compression detected.`)
			p.outln(` - only supplied "/" tested`)
			p.out(indent43 + "Can be ignored for static pages or if no secrets in the page")
			return
		case v == "Test failed as first HTTP request stalled and was terminated":
			p.warning("First request failed (HTTP header request stalled and was terminated)")
			return
		}
	case "POODLE_SSL":
		if v == "not vulnerable, no SSLv3" {
			p.best("not vulnerable (OK)")
			p.out(", no SSLv3 support")
			return
		}
	case "fallback_SCSV":
		switch {
		case v == "supported":
			p.good("Downgrade attack prevention supported (OK)")
			return
		case v == "no protocol below TLS 1.2 offered":
			p.good("No fallback possible (OK)")
			p.out(", no protocol below TLS 1.2 offered")
			return
		case v == "only TLS 1.3 supported":
			p.good("No fallback possible (OK)")
			p.out(", TLS 1.3 is the only protocol")
			return
		case strings.HasPrefix(v, "no protocol below "):
			p.out("No fallback possible, " + v + " (OK)")
			return
		case strings.HasPrefix(v, "some unexpected "):
			s, _, _ := strings.Cut(v, " (likely")
			p.medium(strings.ReplaceAll(s, "'", `"`))
			return
		}
	case "SWEET32":
		if strings.HasPrefix(v, "uses ") && f.Severity == "LOW" {
			p.low("VULNERABLE")
			p.out(", " + v)
			return
		}
	case "DROWN":
		if v == "not vulnerable on this host and port" {
			p.best("not vulnerable on this host and port (OK)")
			if h, ok := m["DROWN_hint"]; ok {
				p.ln()
				if url, ok := strings.CutPrefix(h.Finding, "Make sure you don't use this certificate elsewhere with SSLv2 enabled services, see "); ok {
					p.outln(indent43 + "make sure you don't use this certificate elsewhere with SSLv2 enabled services, see")
					p.out(indent43)
					p.url(url)
				} else if h.Finding == "no RSA certificate, can't be used with SSLv2 elsewhere" {
					p.out(indent43 + "no RSA certificate, thus certificate can't be used with SSLv2 elsewhere")
				} else {
					p.out(indent43 + h.Finding)
				}
			}
			return
		}
	case "LOGJAM":
		cp, hasCP := m["LOGJAM-common_primes"]
		if v == "not vulnerable, no DH EXPORT ciphers," {
			switch {
			case hasCP && cp.Finding == "no DH key with <= TLS 1.2":
				p.good("not vulnerable (OK):")
				p.out(" no DH EXPORT ciphers, no DH key detected with <= TLS 1.2")
				return
			case hasCP && cp.Finding == "--":
				p.good("not vulnerable (OK):")
				p.out(" no DH EXPORT ciphers, no common prime detected")
				return
			case hasCP:
				bits := dhBits(sr)
				p.out("common prime with " + strconv.Itoa(bits) + " bits detected: ")
				p.italic(cp.Finding)
				p.out(" (")
				p.dhQuality(bits, strconv.Itoa(bits)+" bits")
				p.outln("),")
				p.out(indent43 + "but no DH EXPORT ciphers")
				return
			}
		}
	case "BEAST":
		var vuln bool
		for _, proto := range []string{"SSL3", "TLS1"} {
			c, ok := m["BEAST_CBC_"+proto]
			if !ok || c.Severity == "OK" {
				continue
			}
			if vuln {
				p.out(indent43)
			}
			vuln = true
			p.out(proto + ": ")
			list := alignedMaxWidth(c.Finding+" ", indent43+"      ", termWidth)
			if f.Severity == "LOW" {
				p.low(list)
			} else {
				p.medium(list)
			}
			p.ln()
		}
		switch {
		case strings.HasPrefix(v, "VULNERABLE -- but also supports higher protocols "):
			p.out(indent43)
			p.low("VULNERABLE")
			p.out(strings.TrimPrefix(v, "VULNERABLE"))
			return
		case strings.HasPrefix(v, "VULNERABLE -- and no higher protocols"):
			p.out(indent43)
			p.medium("VULNERABLE")
			p.out(strings.TrimPrefix(v, "VULNERABLE"))
			return
		}
	case "LUCKY13":
		if v == "potentially vulnerable, uses TLS CBC ciphers" {
			p.out("potentially ")
			p.low("VULNERABLE")
			p.out(", uses cipher block chaining (CBC) ciphers with TLS. Check patches")
			return
		}
	case "winshock":
		switch {
		case v == "not vulnerable- TLS 1.3-only host":
			p.best("not vulnerable (OK)")
			p.out("- TLS 1.3-only host")
			return
		case v == "check failed, connect problem":
			p.warning("check failed, rerun with cmd line option --header ")
			return
		case v == "not vulnerable":
			p.best("not vulnerable (OK)")
			p.out(winshockReason(sr))
			return
		}
	case "RC4":
		if v == "not vulnerable" {
			p.good("no RC4 ciphers detected (OK)")
			return
		}
	}
	switch {
	case v == "not vulnerable":
		p.notVulnerable(id, false)
	case strings.HasPrefix(v, "not vulnerable, "):
		p.notVulnerable(id, tls13)
		p.out(", " + strings.TrimPrefix(v, "not vulnerable, "))
	case strings.HasPrefix(v, "not vulnerable , "):
		p.notVulnerable(id, tls13)
		p.out(", " + strings.TrimPrefix(v, "not vulnerable , "))
	case strings.HasPrefix(v, "VULNERABLE"):
		p.severity(f.Severity, "VULNERABLE (NOT ok)")
		p.out(strings.TrimPrefix(v, "VULNERABLE"))
	default:
		p.severity(f.Severity, v)
	}
}

// run_winshock's cipher lists, as the IDs of the cipher findings ("x9f", "xc03d").
var winshockCiphers = func() (m [3]map[string]bool) {
	lists := [3]string{
		// aria_ciphers and chacha_ccm_ciphers
		`C0,3D,C0,3F,C0,41,C0,43,C0,45,C0,47,C0,49,C0,4B,C0,4D,C0,4F,C0,51,C0,53,C0,55,C0,57,C0,59,C0,5B,C0,5D,C0,5F,
		C0,61,C0,63,C0,65,C0,67,C0,69,C0,6B,C0,6D,C0,6F,C0,71,C0,3C,C0,3E,C0,40,C0,42,C0,44,C0,46,C0,48,C0,4A,C0,4C,
		C0,4E,C0,50,C0,52,C0,54,C0,56,C0,58,C0,5A,C0,5C,C0,5E,C0,60,C0,62,C0,64,C0,66,C0,68,C0,6A,C0,6C,C0,6E,C0,70,
		CC,14,CC,13,CC,15,CC,A9,CC,A8,CC,AA,C0,AF,C0,AD,C0,A3,C0,9F,CC,AE,CC,AD,CC,AC,C0,AB,C0,A7,C0,A1,C0,9D,CC,AB,
		C0,A9,C0,A5,16,B7,16,B8,13,04,13,05,C0,AE,C0,AC,C0,A2,C0,9E,C0,AA,C0,A6,C0,A0,C0,9C,C0,A8,C0,A4`,
		// camellia_ciphers and more_excluded_ciphers
		`C0,9B,C0,99,C0,97,C0,95,C0,77,C0,73,00,C4,00,C3,00,C2,00,C1,00,88,00,87,00,86,00,85,00,C5,00,89,C0,79,C0,75,
		00,C0,00,84,C0,7B,C0,7D,C0,7F,C0,81,C0,83,C0,85,C0,87,C0,89,C0,8B,C0,8D,C0,8F,C0,91,C0,93,C0,76,C0,72,00,BE,
		00,BD,00,BC,00,BB,00,45,00,44,00,43,00,42,00,BF,00,46,C0,78,C0,74,00,BA,00,41,C0,9A,C0,98,C0,96,C0,94,C0,7A,
		C0,7C,C0,7E,C0,80,C0,82,C0,84,C0,86,C0,88,C0,8A,C0,8C,C0,8E,C0,90,C0,92,C0,2F,C0,30`,
		// wsfixed_ciphers
		`00,9F,00,9D,00,9E,00,9C`,
	}
	for i, l := range lists {
		m[i] = map[string]bool{}
		bytes := strings.FieldsFunc(l, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' })
		for j := 0; j+1 < len(bytes); j += 2 {
			id := strings.TrimLeft(strings.ToLower(bytes[j]), "0") + strings.ToLower(bytes[j+1])
			if bytes[j] == "00" {
				id = strings.TrimLeft(strings.ToLower(bytes[j+1]), "0")
			}
			m[i]["x"+id] = true
		}
	}
	return m
}()

// winshockReason is the reason run_winshock prints after "not vulnerable (OK)", which the JSON drops: the
// first of its TLS 1.2 handshakes that succeeded, judged from the cipher suites the server offers below
// TLS 1.3. A TLS 1.3 server needs no reason.
func winshockReason(sr *report.ScanResult) string {
	for _, f := range sr.Sections["protocols"] {
		if f.ID == "TLS1_3" && strings.HasPrefix(f.Finding, "offered") {
			return ""
		}
	}
	offered := map[string]bool{}
	for _, f := range sr.Sections["serverPreferences"] {
		id, ok := strings.CutPrefix(f.ID, "cipher-")
		if !ok || strings.HasPrefix(id, "tls1_3") || strings.HasPrefix(id, "ssl2") {
			continue
		}
		if _, hex, ok := strings.Cut(id, "_x"); ok {
			offered["x"+hex] = true
		}
	}
	for i, reason := range []string{" - ARIA, CHACHA or CCM ciphers found", " - CAMELLIA or ECDHE_RSA GCM ciphers found",
		" - GCM rollup ciphers found"} {
		for c := range offered {
			if winshockCiphers[i][c] {
				return reason
			}
		}
	}
	return ""
}

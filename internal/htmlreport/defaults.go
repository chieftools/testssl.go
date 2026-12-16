// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package htmlreport

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/chieftools/testssl.go/internal/report"
)

func init() {
	sections["serverDefaults"] = (*page).serverDefaults
}

// run_server_defaults
func (p *page) serverDefaults(sr *report.ScanResult, fs []report.Finding) {
	m := byID(fs)
	p.ln()
	p.headline(" Testing server defaults (Server Hello) ")
	p.ln()
	p.ln()

	if f, ok := m["TLS_extensions"]; ok {
		p.bold(" TLS extensions               ")
		if f.Finding == "(none)" {
			p.outln("(none)")
		} else {
			// fileout turns the quotes into apostrophes. testssl.sh means to wrap whole extensions, but its
			// pattern '{\"' never matches, so no space is left to break at and the line is not wrapped.
			p.outln(strings.ReplaceAll(f.Finding, "'", `"`))
		}
	}
	if f, ok := m["TLS_misses_extension_23"]; ok && f.Severity == "MEDIUM" {
		p.out(indent30)
		p.medium(f.Finding)
		p.ln()
	}
	if f, ok := m["TLS_session_ticket"]; ok {
		p.bold(" Session Ticket RFC 5077 hint ")
		switch v := f.Finding; {
		case strings.HasSuffix(v, " only (<daily)"):
			p.outln(strings.TrimSuffix(strings.TrimPrefix(v, "valid for "), " only (<daily)") +
				", session tickets keys seems to be rotated < daily")
		case strings.HasSuffix(v, " (>daily)"):
			p.out(strings.TrimSuffix(strings.TrimPrefix(v, "valid for "), " (>daily)"))
			p.low(" but: FS requires session ticket keys to be rotated < daily !")
			p.ln()
		default:
			p.outln(v)
		}
	}
	if f, ok := m["SSL_sessionID_support"]; ok {
		p.bold(" SSL Session ID support       ")
		p.outln(f.Finding)
	}
	if f, ok := m["sessionresumption_ticket"]; ok {
		p.bold(" Session Resumption           ")
		switch f.Finding {
		case "supported":
			p.out("tickets: yes, ")
		case "not supported":
			p.out("tickets no, ")
		case "check failed, pls report":
			p.warning("ticket resumption test failed, pls report / ")
		case "check couldn't be performed because of client authentication":
			p.warning("Client Auth: Ticket resumption test not supported / ")
		case "check failed because of connect problem":
			p.warning("connect problem: Ticket resumption test not possible / ")
		}
		switch id := m["sessionresumption_ID"]; id.Finding {
		case "supported":
			p.outln("ID: yes")
		case "not supported", "No Session ID, no resumption":
			p.outln("ID: no")
		case "check failed, pls report":
			p.warning("ID resumption test failed, pls report")
			p.ln()
		case "check couldn't be performed because of client authentication":
			p.warning("Client Auth: ID resumption test not supported")
			p.ln()
		default:
			p.warning("ID resumption test failed")
			p.ln()
		}
	}
	if f, ok := m["early_data"]; ok {
		p.bold(" TLS 1.3 early data support   ")
		switch f.Finding {
		case "No early data: no session SSL ID":
			p.good("no early data")
			p.outln(" (no SSL session ID)")
		case "supported":
			p.out("offered, potentially ")
			p.high("NOT ok")
			p.outln(" (check context, see e.g. RFC 9846 F.5)")
		case "No early data":
			p.good("no early data offered")
			p.ln()
		case "No TLS 1.3 offered":
			p.outln("not offered, as no TLS 1.3 offered")
		case "not tested, as STARTTLS doesn't offer that":
			p.outln(f.Finding)
		case "check failed (no session data)":
			p.warning("check failed (no session data received)")
			p.ln()
		case "check couldn't be performed because of client authentication":
			p.warning("Client Auth: early data check not supported")
			p.ln()
		default:
			p.severity(f.Severity, f.Finding)
			p.ln()
		}
	}
	if f, ok := m["TLS_timestamp"]; ok {
		p.bold(" TLS clock skew")
		p.out("               ")
		switch v := f.Finding; {
		case v == "random":
			p.outln("Random values, no fingerprinting possible ")
		case strings.HasPrefix(v, "off by ") && strings.HasSuffix(v, " seconds from your localtime"):
			p.outln(strings.TrimSuffix(strings.TrimPrefix(v, "off by "), " seconds from your localtime") + " sec from localtime")
		case v == "None returned by SSLv3 through TLSv1.2":
			p.outln("SSLv3 through TLS 1.2 didn't return a timestamp")
		default:
			p.outln(v)
		}
	}
	if f, ok := m["certificate_compression"]; ok {
		p.bold(" Certificate Compression      ")
		p.outln(f.Finding)
	}
	if f, ok := m["clientAuth"]; ok {
		p.bold(" Client Authentication        ")
		p.outln(f.Finding)
		if f.Finding == "optional" || f.Finding == "required" {
			p.bold(" CA List for Client Auth      ")
			first := true
			for _, ca := range fs {
				if ca.ID == "clientAuth_CA_list" || strings.HasPrefix(ca.ID, "clientAuth_CA_list #") {
					if !first {
						p.out(indent30)
					}
					first = false
					p.outln(ca.Finding)
				}
			}
		}
	}

	n, _ := strconv.Atoi(m["cert_numbers"].Finding)
	for i := 1; i <= n; i++ {
		suffix := ""
		if n > 1 {
			suffix = " <hostCert#" + strconv.Itoa(i) + ">"
		}
		c := map[string]report.Finding{}
		for _, f := range fs {
			if id, ok := strings.CutSuffix(f.ID, suffix); ok && (suffix != "" || !strings.Contains(f.ID, " <hostCert#")) {
				if _, dup := c[id]; !dup {
					c[id] = f
				}
			}
		}
		p.certificate(i, n, c)
	}
}

var reTrustNoSNI = regexp.MustCompile(` \((same w/o SNI|SNI mandatory|works w/o SNI|w/o SNI: .*)\)$`)

var reStoreFailure = regexp.MustCompile(`(\S+) (\([^)]*\))\s*`)

// certificate_info for certificate i of n, from its findings by ID without the <hostCert#i> suffix.
func (p *page) certificate(i, n int, c map[string]report.Finding) {
	indent, spaces := "", indent30
	if n > 1 {
		if i == 1 {
			p.ln()
		}
		indent, spaces = "  ", "                                "
		p.out(indent)
		p.headline("Server Certificate #" + strconv.Itoa(i))
		p.ln()
	}
	label := func(s string) {
		p.out(indent)
		p.bold(s)
	}

	if f, ok := c["cert_signatureAlgorithm"]; ok {
		label(" Signature Algorithm          ")
		switch f.Severity {
		case "OK":
			p.good(f.Finding)
		case "MEDIUM":
			// SHA1: browsers warn about it for HTTP, which Cert Chief always assumes
			p.medium(f.Finding)
			p.out(" -- besides: users will receive a ")
			p.high("strong browser WARNING")
		case "CRITICAL":
			p.critical(f.Finding)
		default:
			p.out(f.Finding)
		}
		p.ln()
	}
	if f, ok := c["cert_keySize"]; ok {
		label(" Server key size              ")
		p.keySize(f.Finding)
		p.ln()
	}
	if f, ok := c["cert_keyUsage"]; ok {
		label(" Server key usage             ")
		switch {
		case f.Finding == "No server key usage information":
			p.outln("--")
		case strings.HasPrefix(f.Finding, "Certificate incorrectly used for "):
			// fileout turned the quotes around the usage into apostrophes
			v, rest, _ := strings.Cut(f.Finding, ": '")
			p.outln(strings.TrimSuffix(rest, "'"))
			p.high(indent + indent30 + v)
			p.ln()
		default:
			p.outln(f.Finding)
		}
	}
	if f, ok := c["cert_extKeyUsage"]; ok {
		label(" Server extended key usage    ")
		switch {
		case f.Finding == "No server extended key usage information":
			p.outln("--")
		case strings.HasPrefix(f.Finding, "Certificate incorrectly used for "):
			// fileout turned the quotes around the usage into apostrophes
			v, rest, _ := strings.Cut(f.Finding, ": '")
			p.outln(strings.TrimSuffix(rest, "'"))
			p.high(indent + indent30 + v)
			p.ln()
		default:
			p.outln(f.Finding)
		}
	}
	if f, ok := c["cert_serialNumber"]; ok {
		label(" Serial                       ")
		p.out(f.Finding)
		l := c["cert_serialNumberLen"]
		switch {
		case strings.HasSuffix(l.Finding, " is too long"):
			p.ln()
			p.low(spaces + "NOT ok: length must not exceed 20 bytes (is: " + strings.TrimSuffix(l.Finding, " is too long") + " bytes)")
			p.ln()
		case strings.HasSuffix(l.Finding, " is not enough entropy"):
			p.low(" NOT ok: length should be >= 64 bits entropy (is: " + strings.TrimSuffix(l.Finding, " is not enough entropy") + " bytes)")
			p.ln()
		default:
			p.outln(" (OK: length " + l.Finding + ")")
		}
	}
	if f, ok := c["cert_fingerprintSHA1"]; ok {
		label(" Fingerprints                 ")
		p.outln("SHA1 " + f.Finding)
		p.outln(spaces + "SHA256 " + c["cert_fingerprintSHA256"].Finding)
	}
	if f, ok := c["cert_commonName"]; ok {
		label(" Common Name (CN)             ")
		cn := f.Finding
		if cn == "no CN field in subject" {
			p.out("(" + cn + ")")
		} else {
			p.italic(cn + " ")
		}
		switch wo := c["cert_commonName_wo_SNI"].Finding; {
		case strings.EqualFold(wo, cn):
			p.ln()
		case strings.HasPrefix(wo, "request w/o SNI didn't succeed"):
			p.outln(" (" + wo + ")")
		case strings.Contains(wo, "no CN field"):
			p.outln(", (request w/o SNI: " + wo + ")")
		default:
			p.out(" (CN in response to request w/o SNI: ")
			p.italic(wo + " ")
			p.outln(")")
		}
	}
	if f, ok := c["cert_subjectAltName"]; ok {
		label(" subjectAltName (SAN)         ")
		switch f.Finding {
		case "No SAN, browsers are complaining":
			p.high("missing (NOT ok)")
			p.outln(" -- Browsers are complaining")
		case "Providing no SAN is deprecated":
			p.medium("missing")
			p.outln(" -- no SAN is deprecated")
		default:
			p.italic(alignedMaxWidth(f.Finding+" ", indent+indent30, termWidth))
			p.ln()
		}
	}
	if f, ok := c["cert_trust"]; ok {
		label(" Trust (hostname)             ")
		trust, nosni := f.Finding, ""
		if loc := reTrustNoSNI.FindStringIndex(trust); loc != nil {
			trust, nosni = trust[:loc[0]], trust[loc[0]:]
		}
		switch {
		case f.Severity == "HIGH" && (strings.HasPrefix(trust, "via CN")):
			p.high(trust)
			p.out(" -- Browsers are complaining")
		case f.Severity == "HIGH":
			p.high(trust)
		case f.Severity == "MEDIUM":
			p.medium(trust)
			if strings.HasSuffix(trust, " only") {
				p.out(" -- CN only match is deprecated")
			}
		default:
			p.good(trust)
		}
		p.outln(nosni)
		if _, ok := c["cert_trust_wildcard"]; ok {
			p.out(spaces)
			p.low("wildcard certificate")
			p.outln(" could be problematic, see other hosts at")
			p.outln(spaces + "https://search.censys.io/search?resource=hosts&virtual_hosts=INCLUDE&q=" + c["cert_fingerprintSHA256"].Finding)
		}
	}
	if f, ok := c["cert_chain_of_trust"]; ok {
		label(" Chain of trust")
		p.out("               ")
		p.chainOfTrust(f, spaces)
		p.ln()
	}
	if f, ok := c["cert_certificatePolicies_EV"]; ok {
		label(" EV cert")
		p.out(" (experimental)       ")
		p.outln(f.Finding + " ")
	}
	if f, ok := c["cert_expirationStatus"]; ok {
		label(" Certificate Validity (UTC)   ")
		p.severity(f.Severity, f.Finding)
		p.outln(" (" + c["cert_notBefore"].Finding + " --> " + c["cert_notAfter"].Finding + ")")
		if l, ok := c["cert_extlifeSpan"]; ok && l.Severity != "OK" {
			p.out(spaces)
			switch {
			case strings.HasSuffix(l.Finding, " > 825 days"):
				p.medium("> 825 days issued after 2018/03/01 is too long")
				p.ln()
			case strings.HasSuffix(l.Finding, " =< 825 days"):
				p.outln(">= 825 days certificate life time but issued before 2018/03/01")
			case strings.HasSuffix(l.Finding, " > 398 days"):
				p.medium("> 398 days issued after 2020/09/01 is too long")
				p.ln()
			case strings.HasSuffix(l.Finding, " =< 398 days"):
				p.outln(">= 398 days certificate life time but issued before 2020/09/01")
			case l.Severity == "HIGH":
				p.high(">= 10 years is way too long")
				p.ln()
			default:
				p.medium(">= 5 years is too long")
				p.ln()
			}
		}
	}
	if f, ok := c["cert_eTLS"]; ok {
		label(` ETS/"eTLS"`)
		p.out(", visibility info  ")
		p.severity(f.Severity, f.Finding)
		p.ln()
	}
	if f, ok := c["cert_crlDistributionPoints"]; ok {
		label(" Certificate Revocation List  ")
		// several are one per line on the screen, separated by spaces in the JSON
		for k, line := range strings.Split(f.Finding, " ") {
			if k > 0 {
				p.out(spaces)
			}
			p.outln(line)
		}
	}
	if f, ok := c["cert_ocspURL"]; ok {
		label(" OCSP URI                     ")
		// several are one per line on the screen, separated by spaces in the JSON
		for k, line := range strings.Split(f.Finding, " ") {
			if k > 0 {
				p.out(spaces)
			}
			p.outln(line)
		}
	}
	if _, ok := c["cert_revocation"]; ok {
		p.out(spaces)
		p.high("NOT ok --")
		p.outln(" neither CRL nor OCSP URI provided")
	}
	if f, ok := c["OCSP_stapling"]; ok {
		label(" OCSP stapling                ")
		switch {
		case f.Finding == "not offered":
			p.severity(f.Severity, f.Finding)
		case f.Finding == "offered":
			p.good("offered")
		case strings.HasPrefix(f.Finding, " not sure what's going on here"):
			p.out("(response status unknown)")
		default:
			p.severity(f.Severity, f.Finding)
		}
		if r, ok := c["cert_ocspRevoked"]; ok {
			p.out(", ")
			switch r.Finding {
			case "not revoked":
				p.good(r.Finding)
			case "revoked":
				p.critical(r.Finding)
			default:
				p.warning("error querying OCSP responder")
				p.out(" (" + r.Finding + ")")
			}
		}
		p.ln()
	}
	if f, ok := c["cert_mustStapleExtension"]; ok {
		label(" OCSP must staple extension   ")
		switch f.Finding {
		case "supported":
			p.good("supported")
		case "extension detected but no OCSP stapling provided":
			p.high("requires OCSP stapling (NOT ok)")
		default:
			p.out(f.Finding)
		}
		p.ln()
	}
	if f, ok := c["DNS_CAArecord"]; ok {
		label(" DNS CAA RR")
		p.out(" (experimental)    ")
		switch f.Finding {
		case "not checked IP address scan, no domain to query":
			p.out("not checked: IP address scan, no domain to query")
		case "check skipped as instructed":
			p.out("(instructed to minimize/skip DNS queries)")
		case "--":
			p.low("not offered")
		default:
			p.good("available")
			p.out(` - please check for match with "Issuer" below: `)
			p.italic(alignedMaxWidth(f.Finding, indent+indent30, termWidth))
		}
		p.ln()
	}
	if f, ok := c["certificate_transparency"]; ok {
		label(" Certificate Transparency     ")
		if v, ok := strings.CutPrefix(f.Finding, "yes ("); ok && f.Severity == "OK" {
			p.good("yes")
			p.outln(" (" + v)
		} else {
			p.outln(f.Finding)
		}
	}
	if f, ok := c["certs_countServer"]; ok {
		label(" Certificates provided")
		p.out("        " + f.Finding)
		if c["certs_list_ordering_problem"].Finding == "yes" {
			p.low(" (certificate list ordering problem)")
		}
		p.ln()
	}
	if f, ok := c["cert_caIssuers"]; ok {
		label(" Issuer                       ")
		p.issuer(f.Finding)
		p.ln()
	}
	for k := 1; ; k++ {
		e, ok := c["intermediate_cert_expiration <#"+strconv.Itoa(k)+">"]
		if !ok {
			break
		}
		if k == 1 {
			label(" Intermediate cert validity   ")
		} else {
			p.out(spaces)
		}
		p.out("#" + strconv.Itoa(k) + ": ")
		p.severity(e.Severity, e.Finding)
		p.out(" (" + c["intermediate_cert_notAfter <#"+strconv.Itoa(k)+">"].Finding + "). ")
		cn, iss, _ := strings.Cut(c["intermediate_cert_chain <#"+strconv.Itoa(k)+">"].Finding, " <-- ")
		p.italic(strings.TrimLeft(cn, " "))
		p.out(" <-- ")
		p.italic(strings.TrimLeft(iss, " "))
		p.ln()
	}
	if f, ok := c["intermediate_cert_badOCSP"]; ok {
		label(" Intermediate Bad OCSP")
		p.out(" (exp.) ")
		if f.Severity == "OK" {
			p.good("Ok")
		} else {
			p.medium("NOT ok")
		}
		p.ln()
	}
	p.ln()
}

// keySize is the screen text of cert_keySize, e.g. "EC 256 bits (curve P-256)".
func (p *page) keySize(v string) {
	algo, rest, ok := strings.Cut(v, " ")
	bitsStr, tail, ok2 := strings.Cut(rest, " bits")
	bits, err := strconv.Atoi(bitsStr)
	if !ok || !ok2 || err != nil {
		p.out(v)
		return
	}
	p.out(algo + " ")
	switch algo {
	case "EC":
		switch {
		case bits <= 110:
			p.critical(bitsStr)
		case bits <= 123:
			p.high(bitsStr)
		case bits <= 163:
			p.medium(bitsStr)
		case bits <= 224:
			p.out(bitsStr)
		default:
			p.good(bitsStr)
		}
		p.out(" bits")
	default:
		switch {
		case bits <= 512:
			p.critical(bitsStr)
			p.out(" bits")
		case bits <= 768:
			p.high(bitsStr)
			p.out(" bits")
		case bits <= 1024:
			p.medium(bitsStr)
			p.out(" bits")
		case bits <= 2048:
			p.out(bitsStr + " bits")
		case bits <= 4096:
			p.good(bitsStr)
			p.out(" bits")
		default:
			p.warning("weird key size: " + bitsStr + " bits")
			p.out(" (could cause compatibility problems)")
		}
	}
	if e, ok := strings.CutPrefix(tail, " (exponent is 1)"); ok {
		p.out(" (exponent is ")
		p.critical("1")
		p.out(")" + e)
		return
	}
	p.out(tail)
}

// chainOfTrust is determine_trust's verdict from cert_chain_of_trust.
func (p *page) chainOfTrust(f report.Finding, spaces string) {
	v := f.Finding
	switch {
	case strings.HasPrefix(v, "passed."):
		p.good("Ok   ")
		p.warning(strings.TrimSpace(strings.TrimPrefix(v, "passed.")))
	case strings.HasPrefix(v, "failed "):
		p.critical("NOT ok")
		code := strings.TrimPrefix(v, "failed ")
		code, warn, _ := strings.Cut(code, ". ")
		code = strings.TrimSuffix(code, ".")
		p.out(" ")
		if strings.Contains(code, "pls report") {
			p.warning(code)
		} else {
			p.out(code)
		}
		if warn != "" {
			p.out("\n" + spaces)
			p.warning(warn)
		}
	case strings.HasPrefix(v, "Some certificate trust checks failed -> "):
		notok, ok, _ := strings.Cut(strings.TrimPrefix(v, "Some certificate trust checks failed -> "), ", OK -> ")
		p.critical("NOT ok")
		p.critical(":")
		// notok_was and ok_was were built by prepending, in reverse order of the stores
		fails := reStoreFailure.FindAllStringSubmatch(notok, -1)
		for k := len(fails) - 1; k >= 0; k-- {
			p.high(" " + fails[k][1] + " ")
			p.out(fails[k][2])
		}
		p.ln()
		// the spaces before it are tm_out: terminal only
		p.good("OK: " + ok + " ")
	case strings.HasPrefix(v, "Issuer removed from one or more root stores ("):
		p.italic(strings.TrimSuffix(strings.TrimPrefix(v, "Issuer removed from one or more root stores ("), ")"))
		p.out(" is ")
		p.critical("actively removed from one or more root stores (NOT ok)")
		p.ln()
	default:
		p.severity(f.Severity, v)
	}
}

// issuer is the Issuer line from cert_caIssuers, "CN (O from C)".
func (p *page) issuer(v string) {
	if v == "selfsigned" {
		p.critical("self-signed (NOT ok)")
		return
	}
	i := strings.LastIndex(v, " (")
	if i < 0 || !strings.HasSuffix(v, ")") {
		p.italic(v)
		return
	}
	p.italic(v[:i])
	org := v[i+2 : len(v)-1]
	p.out(" (")
	if o, c, ok := cutLast(org, " from "); ok {
		p.italic(o)
		p.out(" from ")
		p.italic(c)
	} else {
		p.italic(org)
	}
	p.out(")")
}

func cutLast(s, sep string) (string, string, bool) {
	i := strings.LastIndex(s, sep)
	if i < 0 {
		return s, "", false
	}
	return s[:i], s[i+len(sep):], true
}

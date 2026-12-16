// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package htmlreport

import (
	"regexp"
	"strings"

	"github.com/chieftools/testssl.go/internal/report"
)

func init() {
	sections["headerResponse"] = (*page).headerResponse
}

var securityHeaders = map[string]string{
	"X-Frame-Options": "OK", "X-Content-Type-Options": "OK", "Content-Security-Policy": "OK",
	"X-Content-Security-Policy": "INFO", "X-WebKit-CSP": "INFO", "Content-Security-Policy-Report-Only": "OK",
	"Expect-CT": "INFO", "Permissions-Policy": "OK", "Cross-Origin-Opener-Policy": "INFO",
	"Cross-Origin-Resource-Policy": "INFO", "Cross-Origin-Embedder-Policy": "INFO", "X-XSS-Protection": "INFO",
	"Access-Control-Allow-Origin": "INFO", "Access-Control-Allow-Credentials": "INFO", "Upgrade": "INFO",
	"X-Served-By": "INFO", "Referrer-Policy": "INFO", "X-UA-Compatible": "INFO", "Cache-Control": "INFO",
	"Pragma": "INFO", "X-Permitted-Cross-Domain-Policies": "INFO", "Origin-Agent-Cluster": "INFO",
	"Document-Policy": "INFO", "Clear-Site-Data": "INFO", "Reporting-Endpoints": "INFO", "Report-To": "INFO",
	"NEL": "INFO",
}

var (
	reEmphasizeWord   = regexp.MustCompile(`(?i)^(Unix|Debian|Win32|Win64|Ubuntu|buster|stretch|jessie|squeeze|wheezy|lenny|SUSE|Red Hat Enterprise Linux|Red Hat|CentOS|Via|X-Forwarded|X-TYPO3-Parsetime|Liferay-Portal|X-Cache-Lookup|X-Cache|X-Squid|X-Server|X-Varnish|X-OWA-Version|MicrosoftSharePointTeamServices|X-Application-Context|X-Version|X-Powered-By|X-UA-Compatible|Link|X-DNS-Prefetch-Control|X-Rack-Cache|X-Runtime|X-Pingback|X-Permitted-Cross-Domain-Policies|X-AspNet-Version|X-AspNetMvc-Version|x-note/|x-global-transaction-id|X-Global-Transaction-ID|Alt-Svc|system-wsgw-management-loopback)`)
	reEmphasizeDigits = regexp.MustCompile(`^[0-9]{1,7}`)
	// run_rp_banner's headers, which its JSON finding runs together
	reProxyHeader = regexp.MustCompile(`(?i)(Via:|X-Cache|X-Squid|X-Varnish:|X-Server-Name:|X-Server-Port:|x-forwarded|Forwarded)`)
)

// emphasize is emphasize_stuff_in_headers: known banner words in bold brown, numbers in brown.
func (p *page) emphasize(s string) {
	var plain strings.Builder
	flush := func() {
		if plain.Len() > 0 {
			p.out(plain.String())
			plain.Reset()
		}
	}
	for s != "" {
		if m := reEmphasizeWord.FindString(s); m != "" {
			flush()
			p.span("color:#8a7237;font-weight:bold;", m)
			s = s[len(m):]
		} else if m := reEmphasizeDigits.FindString(s); m != "" {
			flush()
			p.span("color:#8a7237;", m)
			s = s[len(m):]
		} else {
			plain.WriteByte(s[0])
			s = s[1:]
		}
	}
	flush()
	p.ln()
}

// screenQuotes undoes fileout's change of double into single quotes for the headers whose syntax has double
// quotes only (JSON in Report-To and NEL, structured fields); a Content-Security-Policy keeps its 'self'.
func screenQuotes(header, v string) string {
	switch header {
	case "Report-To", "NEL", "Permissions-Policy", "Reporting-Endpoints", "Document-Policy", "Clear-Site-Data":
		return strings.ReplaceAll(v, "'", `"`)
	}
	if strings.HasPrefix(v, "{") || strings.HasPrefix(v, "[") {
		return strings.ReplaceAll(v, "'", `"`)
	}
	return v
}

// run_http_header and the header checks after it, in the order of their findings.
func (p *page) headerResponse(sr *report.ScanResult, fs []report.Finding) {
	m := byID(fs)
	p.ln()
	p.headline(` Testing HTTP header response @ "/" `)
	p.ln()
	p.ln()
	const label = " HTTP Status Code           "
	firstSecurity := true
	afterEmpty := false
	for k, f := range fs {
		switch id := f.ID; {
		case id == "HTTP_status_code":
			switch v := f.Finding; {
			case v == "HTTP header reply empty":
				p.bold(label)
				p.warning("HTTP header reply empty. ")
				afterEmpty = true
				continue
			case v == "No HTTP status code":
				if !afterEmpty {
					p.bold(label)
				}
				p.warning("No HTTP status code.")
				p.ln()
			case v == "HTTP header request failed":
				p.bold(label)
				p.warning(" likely HTTP header requests failed (#lines: 0)")
				p.ln()
				// testssl.sh adds "Rerun with DEBUG>=1 and inspect <its temporary file>", a path the JSON lacks
				p.ln()
			case strings.HasPrefix(v, "Unexpected "):
				status, _, _ := strings.Cut(strings.TrimPrefix(v, "Unexpected "), " @ ")
				p.bold(label)
				p.out("  " + status)
				p.warning(`. Oh, didn't expect "` + status + `"`)
				p.ln()
			default:
				status, rest, _ := strings.Cut(v, " ('/')")
				p.bold(label)
				p.out("  " + status)
				switch code, _, _ := strings.Cut(status, " "); code {
				case "301", "302", "307", "308":
					redirect := ""
					if r, ok := m["insecure_redirect"]; ok {
						redirect = strings.TrimSuffix(strings.TrimPrefix(r.Finding, "Redirect to insecure URL: '"), "'")
					}
					p.out(`, redirecting to "`)
					p.url(redirect)
					p.out(`"`)
					if redirect != "" {
						p.high(" -- Redirect to insecure URL (NOT ok)")
					}
				case "200", "204":
				case "206":
					p.out(" -- WHAT?")
				case "400":
					p.cyan(" (Hint: better try another URL)")
				case "401":
					if a, ok := strings.CutPrefix(rest, " -- "); ok {
						p.out("  " + a)
					}
				case "404":
					p.out(` (Hint: supply a path which doesn't give a "` + status + `")`)
				}
				p.ln()
			}
			afterEmpty = false
		case id == "scanProblem":
			// run_http_header prints the label before each try, but not again after a failed request
			if k == 0 || fs[k-1].Finding != "HTTP header request failed" {
				p.bold(label)
			}
			p.magenta(f.Finding)
			p.ln()
			switch {
			case strings.HasSuffix(f.Finding, "missing X448 curve."):
				p.outln(indent30 + "OpenSSL 1.1.1 might help. Skipping complete HTTP header section.")
			case strings.HasSuffix(f.Finding, "missing X25519 curve."):
				p.outln(indent30 + "OpenSSL 1.1.0 might help. Skipping complete HTTP header section.")
			case strings.HasSuffix(f.Finding, "missing X25519/X448 curves."):
				p.outln("                            OpenSSL >=1.1.0 might help. Skipping complete HTTP header section.")
			default:
				p.outln("Skipping complete HTTP header section.")
			}
			p.ln()
		case id == "HTTP_clock_skew":
			p.bold(" HTTP clock skew              ")
			if d, ok := strings.CutSuffix(f.Finding, " seconds from localtime"); ok {
				p.out(d + " sec from localtime")
			} else {
				p.out(f.Finding)
			}
			if a, ok := m["HTTP_headerAge"]; ok {
				p.ln()
				p.bold(" HTTP Age")
				age, _, _ := strings.Cut(a.Finding, " ")
				p.out(" (RFC 7234)          " + age)
				if a.Severity == "LOW" {
					p.out(", ")
					p.low("RFC 7234, sec 1.2.1. requires numbers")
				}
			}
			p.ln()
		case id == "ipv4_in_header":
			if k == 0 || fs[k-1].ID != "ipv4_in_header" {
				p.bold(" IPv4 address in header       ")
			} else {
				p.out(indent30)
			}
			const msg = " (check if it's your IP address or e.g. a cluster IP)"
			p.medium(strings.TrimSuffix(f.Finding, msg))
			p.outln("\n" + indent30 + strings.TrimPrefix(msg, " "))
		case id == "HSTS":
			p.bold(" Strict Transport Security    ")
			p.severity(f.Severity, f.Finding)
			p.ln()
		case id == "HSTS_time":
			p.bold(" Strict Transport Security    ")
			p.hsts(f, m)
			p.ln()
		case id == "HPKP":
			p.bold(" Public Key Pinning           ")
			if f.Finding == "No support for HTTP Public Key Pinning" {
				p.outln("--")
			} else {
				p.outln(f.Finding)
			}
		case id == "banner_server":
			p.bold(" Server banner                ")
			switch f.Finding {
			case "No Server banner line in header, interesting!":
				p.outln(`(no "Server" line in header, interesting!)`)
			case "Server banner is empty":
				p.outln("exists but empty string")
			default:
				p.emphasize(f.Finding)
			}
		case id == "banner_application":
			p.bold(" Application banner           ")
			if f.Finding == "No application banner found" {
				p.outln("--")
			} else {
				for i, b := range strings.Split(f.Finding, ", ") {
					if i > 0 {
						p.out(indent30)
					}
					p.emphasize(b)
				}
			}
		case id == "cookie_count":
			p.bold(" Cookie(s)                    ")
			p.cookies(f, m, fs)
		case securityHeaders[id] != "" || securityHeaders[strings.TrimSuffix(id, "_multiple")] != "":
			if strings.HasSuffix(id, "_multiple") {
				continue // shown with its header
			}
			if firstSecurity {
				p.bold(" Security headers             ")
			} else {
				p.out(indent30)
			}
			if _, multi := m[id+"_multiple"]; multi {
				p.medium("misconfiguration: ")
				p.italic(id)
				p.medium(" 2x")
				p.outln(" -- checking first one only")
				p.out(indent30)
			}
			firstSecurity = false
			p.severity(securityHeaders[id], id)
			wrapped := alignedMaxWidth(id[2:]+": "+screenQuotes(id, f.Finding), indent30+"  ", termWidth)
			p.outln(strings.TrimPrefix(wrapped, id[2:]))
		case id == "security_headers":
			p.bold(" Security headers             ")
			p.medium("--")
			p.ln()
		case id == "banner_reverseproxy":
			p.bold(" Reverse Proxy banner         ")
			if f.Finding == "--" {
				p.outln("--")
			} else {
				locs := reProxyHeader.FindAllStringIndex(f.Finding, -1)
				start := 0
				var parts []string
				for _, l := range locs {
					if l[0] > start {
						parts = append(parts, f.Finding[start:l[0]])
						start = l[0]
					}
				}
				parts = append(parts, f.Finding[start:])
				for i, b := range parts {
					if i > 0 {
						p.out(indent30)
					}
					p.emphasize(b)
				}
			}
			p.ln()
		}
	}
	_, proxy := m["banner_reverseproxy"]
	_, problem := m["scanProblem"]
	if !proxy && !problem {
		p.ln()
	}
}

// run_hsts' line from HSTS_time, HSTS_subdomains and HSTS_preload.
func (p *page) hsts(f report.Finding, m map[string]report.Finding) {
	v := f.Finding
	switch {
	case strings.HasPrefix(v, "misconfiguration, specified not a number"):
		p.medium(`misconfiguration: \'` + `\' is not a valid max-age specification`)
	case strings.HasPrefix(v, "misconfiguration, parameter max-age"):
		p.medium("misconfiguration: HSTS max-age (recommended > 15552000 seconds = 180 days ) is required but missing")
	case v == "0. HSTS is disabled":
		p.low("HSTS max-age is set to 0. HSTS is disabled")
	case f.Severity == "OK":
		// "365 days (=31536000 seconds) > 15552000 seconds"
		days, rest, _ := strings.Cut(v, " (=")
		secs, _, _ := strings.Cut(rest, " seconds")
		p.good(days)
		p.out("=" + secs + " s")
	case strings.HasPrefix(v, "max-age too short. "):
		// "max-age too short. 30 days (=2592000 seconds) < 15552000 seconds"
		days, rest, _ := strings.Cut(strings.TrimPrefix(v, "max-age too short. "), " (=")
		secs, _, _ := strings.Cut(rest, " seconds")
		p.medium(secs + " s = " + days + " is too short ( >= 15552000 seconds recommended)")
	default:
		p.severity(f.Severity, v)
	}
	if m["HSTS_subdomains"].Finding == "includes subdomains" {
		p.good(", includeSubDomains")
	} else {
		p.litecyan(", just this domain")
	}
	if m["HSTS_preload"].Finding == "domain IS marked for preloading" {
		p.good(", preload")
	}
}

// run_cookie_flags' line from cookie_count, cookie_secure, cookie_httponly and the NetScaler cookies.
func (p *page) cookies(f report.Finding, m map[string]report.Finding, fs []report.Finding) {
	count, rest, _ := strings.Cut(f.Finding, " at '/'")
	msg := ""
	switch {
	case strings.Contains(rest, "30x detected"):
		msg = " -- maybe better try target URL of 30x"
	case strings.Contains(rest, "maybe missed the application"):
		code, _, _ := strings.Cut(strings.TrimPrefix(m["HTTP_status_code"].Finding, "Unexpected "), " ")
		msg = " -- HTTP status " + code + " signals you maybe missed the web application"
	}
	if count == "0" {
		p.outln(`(none issued at "/")` + msg)
	} else {
		p.out(count + " issued: ")
		negative := "NOT"
		if count != "1" {
			negative = "NONE"
		}
		ratio := func(v string) {
			// "All (3) at '/' marked as secure" or "2/3 at '/' marked as secure"
			n := count + "/" + count
			if !strings.HasPrefix(v, "All (") {
				n, _, _ = strings.Cut(v, " ")
			}
			if strings.HasPrefix(n, "0/") {
				p.medium(negative)
			} else {
				p.good(n)
			}
		}
		ratio(m["cookie_secure"].Finding)
		p.out(" secure, ")
		ratio(m["cookie_httponly"].Finding)
		p.outln(" HttpOnly" + msg)
	}
	for _, c := range fs {
		if c.ID != "cookie_netscaler" {
			continue
		}
		// "regular NetScaler cookie SOCS issued, its value (…) couldn't be decoded"
		name := strings.TrimPrefix(c.Finding, "regular NetScaler cookie ")
		name, _, _ = strings.Cut(name, " issued")
		p.out(indent30 + "NetScaler cookie ")
		p.italic(name)
		p.outln(" (couldn't be decoded)")
	}
}

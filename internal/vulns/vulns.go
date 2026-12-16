// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package vulns

import (
	"fmt"
	"strings"

	"github.com/chieftools/testssl.go/internal/ciphers"
	"github.com/chieftools/testssl.go/internal/model"
	"github.com/chieftools/testssl.go/internal/report"
	"github.com/chieftools/testssl.go/internal/serverdefaults"
)

type check struct{ id, cve, cwe string }

var (
	heartbleed   = check{"heartbleed", "CVE-2014-0160", "CWE-119"}
	ccs          = check{"CCS", "CVE-2014-0224", "CWE-310"}
	ticketbleed  = check{"ticketbleed", "CVE-2016-9244", "CWE-200"}
	opossum      = check{"opossum", "CVE-2025-49812", "CWE-287"}
	robot        = check{"ROBOT", "CVE-2017-17382 CVE-2017-17427 CVE-2017-17428 CVE-2017-13098 CVE-2017-1000385 CVE-2017-13099 CVE-2016-6883 CVE-2012-5081 CVE-2017-6168", "CWE-203"}
	secureRenego = check{"secure_renego", "", "CWE-310"}
	clientRenego = check{"secure_client_renego", "CVE-2011-1473", "CWE-310"}
	crime        = check{"CRIME_TLS", "CVE-2012-4929", "CWE-310"}
	breach       = check{"BREACH", "CVE-2013-3587", "CWE-310"}
	poodle       = check{"POODLE_SSL", "CVE-2014-3566", "CWE-310"}
	fallback     = check{"fallback_SCSV", "", ""}
	sweet32      = check{"SWEET32", "CVE-2016-2183 CVE-2016-6329", "CWE-327"}
	freak        = check{"FREAK", "CVE-2015-0204", "CWE-310"}
	drown        = check{"DROWN", "CVE-2016-0800 CVE-2016-0703", "CWE-310"}
	drownHint    = check{"DROWN_hint", "CVE-2016-0800 CVE-2016-0703", "CWE-310"}
	logjam       = check{"LOGJAM", "CVE-2015-4000", "CWE-310"}
	commonPrimes = check{"LOGJAM-common_primes", "CVE-2015-4000", "CWE-310"}
	beast        = check{"BEAST", "CVE-2011-3389", "CWE-20"}
	lucky13      = check{"LUCKY13", "CVE-2013-0169", "CWE-310"}
	winshock     = check{"winshock", "CVE-2014-6321", "CWE-94"}
	rc4          = check{"RC4", "CVE-2013-2566 CVE-2015-2808", "CWE-310"}
)

func (c check) finding(severity, text string) report.Finding {
	return report.Finding{ID: c.id, Severity: severity, CVE: c.cve, CWE: c.cwe, Finding: text}
}

// bare is a finding testssl.sh writes without CVE and CWE.
func (c check) bare(severity, text string) report.Finding {
	return report.Finding{ID: c.id, Severity: severity, Finding: text}
}

// tls13Only is testssl.sh's TLS13_ONLY: TLS 1.3 offered and no lower protocol known to be offered.
func tls13Only(s *model.Server) bool {
	return s.Offers(model.TLS13) && !s.Offers(model.TLS12) && !s.Offers(model.TLS11) && !s.Offers(model.TLS10) &&
		!s.Offers(model.SSLv3)
}

// shortcut is shortcut_tls13_only().
func (c check) shortcut(added string) report.Finding {
	return c.finding("OK", "not vulnerable"+added)
}

// highest returns the protocol a ClientHello with version TLS 1.2 negotiates (the "03" probes of testssl.sh):
// the highest protocol offered up to TLS 1.2. ok is false when there is none.
func highest(s *model.Server) (model.Protocol, bool) {
	for _, p := range []model.Protocol{model.TLS12, model.TLS11, model.TLS10, model.SSLv3} {
		if s.Offers(p) {
			return p, true
		}
	}
	return 0, false
}

func set(lists ...[]string) map[string]bool {
	m := map[string]bool{}
	for _, l := range lists {
		for _, c := range l {
			m[c] = true
		}
	}
	return m
}

// accepts reports whether the server accepts one of the ciphers with protocol p.
func accepts(s *model.Server, p model.Protocol, list map[string]bool) bool {
	for _, c := range s.Ciphers {
		if c.Protocol == p && list[c.Code] {
			return true
		}
	}
	return false
}

// acceptsHello reports whether a TLS 1.2 ClientHello offering the ciphers succeeds.
func acceptsHello(s *model.Server, list map[string]bool) bool {
	p, ok := highest(s)
	return ok && accepts(s, p, list)
}

// name is how testssl.sh displays a cipher by default: the OpenSSL name, or the RFC name if there is none.
func name(c *ciphers.Cipher) string {
	if c.OpenSSL == "-" || c.OpenSSL == "" {
		return c.RFC
	}
	return c.OpenSSL
}

// Needs returns the IDs of the checks that need a probe for this server, in testssl.sh order. All other
// findings of the vulnerabilities section follow from the model.
func Needs(s *model.Server) []string {
	var out []string
	t13 := tls13Only(s)
	http := s.Service == "HTTP"
	if !t13 && maybeExtension(s, "heartbeat") {
		out = append(out, heartbleed.id)
	}
	if !t13 {
		out = append(out, ccs.id)
	}
	if !t13 && (http || s.ClientAuthRequired) && maybeExtension(s, "session ticket") {
		out = append(out, ticketbleed.id)
	}
	if !s.StartTLS && (http || s.ClientAuthRequired) {
		out = append(out, opossum.id)
	}
	if !t13 && robotApplies(s) {
		out = append(out, robot.id)
	}
	if !t13 {
		out = append(out, secureRenego.id)
		if !s.ClientAuthRequired {
			out = append(out, clientRenego.id)
		}
		out = append(out, crime.id)
	}
	if http && !s.ClientAuthRequired {
		out = append(out, breach.id)
	}
	if _, low := fallbackProtocols(s); low != "" {
		out = append(out, fallback.id)
	}
	if !t13 && s.DHGroupTLS12 == "" && acceptsHello(s, set(logjamAllDH)) {
		// run_logjam's own handshake for the DH key, as run_fs left DH_GROUP_OFFERED empty
		out = append(out, commonPrimes.id)
	}
	if winshockNeedsProbe(s) {
		out = append(out, winshock.id)
	}
	return out
}

// Findings returns the vulnerabilities section, in the order and with the texts of testssl.sh's default run.
func Findings(s *model.Server) []report.Finding {
	var out []report.Finding
	add := func(fs ...report.Finding) { out = append(out, fs...) }
	probe := func(c check) {
		if v, ok := s.Probes[c.id]; ok {
			add(c.finding(v.Severity, v.Finding))
		}
	}
	t13 := tls13Only(s)
	http := s.Service == "HTTP"

	// run_heartbleed
	switch {
	case t13:
		add(heartbleed.shortcut(", TLS 1.3-only host"))
	case !maybeExtension(s, "heartbeat"):
		add(heartbleed.finding("OK", "not vulnerable, no heartbeat extension"))
	default:
		probe(heartbleed)
	}

	// run_ccs_injection
	if t13 {
		add(ccs.shortcut(", TLS 1.3-only host"))
	} else {
		probe(ccs)
	}

	// run_ticketbleed
	switch {
	case t13:
		add(ticketbleed.shortcut(", TLS 1.3-only host unaffected"))
	case !http && !s.ClientAuthRequired:
		add(ticketbleed.finding("INFO", "not applicable, not HTTP"))
	case !maybeExtension(s, "session ticket"):
		add(ticketbleed.finding("OK", "no session ticket extension"))
	default:
		probe(ticketbleed)
	}

	// run_opossum
	if !s.StartTLS {
		switch {
		case http || s.ClientAuthRequired:
			probe(opossum)
		case s.Service == "IMAP" || s.Service == "FTP" || s.Service == "POP3" || s.Service == "SMTP" ||
			s.Service == "LMTP" || s.Service == "NNTP":
			add(opossum.finding("INFO", "not yet implemented"))
		default:
			add(opossum.finding("INFO", "not applicable, not HTTP"))
		}
	}

	// run_robot
	switch {
	case t13:
		add(robot.shortcut(", TLS 1.3-only hosts have no RSA ciphers"))
	case !robotApplies(s):
		add(robot.finding("OK", "not vulnerable, no RSA key transport cipher"))
	default:
		probe(robot)
	}

	// run_renego
	if t13 {
		add(secureRenego.shortcut(", no renegotiation support in TLS 1.3-only servers"))
		add(clientRenego.shortcut(", no renegotiation support in TLS 1.3-only servers"))
	} else {
		probe(secureRenego)
		if s.ClientAuthRequired {
			add(clientRenego.bare("WARN", "not having provided client certificate and private key file, the client x509-based authentication prevents this from being tested"))
		} else {
			probe(clientRenego)
		}
	}

	// run_crime. "3eonly" is upstream's typo.
	if t13 {
		add(crime.shortcut(", no compression in TLS 1.3eonly servers"))
	} else {
		probe(crime)
	}

	// run_breach
	switch {
	case !http && !s.ClientAuthRequired:
	case s.ClientAuthRequired:
		add(breach.finding("WARN", "not having provided client certificate and private key file, the client x509-based authentication prevents this from being tested"))
	default:
		probe(breach)
	}

	add(poodleFinding(s, t13))
	add(fallbackFinding(s)...)
	add(sweet32Finding(s, t13))
	add(freakFinding(s, t13))
	add(drownFindings(s)...)
	add(logjamFindings(s, t13)...)
	add(beastFindings(s, t13)...)
	add(lucky13Finding(s, t13))
	add(winshockFindings(s, t13)...)
	add(rc4Finding(s, t13))
	return out
}

// maybeExtension reports whether the server may support the extension. With no extensions known testssl.sh
// determines them again in the check itself (determine_tls_extensions), so the probe has to run.
func maybeExtension(s *model.Server, name string) bool {
	return len(s.Extensions) == 0 || s.HasExtension(name)
}

// robotApplies is the cipher test of run_robot(): it only probes servers with RSA key transport ciphers.
func robotApplies(s *model.Server) bool {
	return acceptsHello(s, set(robotRSA, robotAESRSA))
}

func poodleFinding(s *model.Server, t13 bool) report.Finding {
	switch {
	case t13 || !s.Offers(model.SSLv3):
		return poodle.finding("OK", "not vulnerable, no SSLv3")
	case accepts(s, model.SSLv3, set(poodleCBC)):
		return poodle.finding("HIGH", "VULNERABLE, uses SSLv3+CBC")
	default:
		return poodle.finding("OK", "not vulnerable")
	}
}

// fallbackProtocols returns run_tls_fallback_scsv()'s highest protocol up to TLS 1.2 and the next lower one
// it simulates a fallback to (empty when there is none).
func fallbackProtocols(s *model.Server) (high, low string) {
	order := []model.Protocol{model.TLS12, model.TLS11, model.TLS10, model.SSLv3}
	for i, p := range order {
		if !s.Offers(p) {
			continue
		}
		high = p.Name()
		for _, q := range order[i+1:] {
			if s.Offers(q) {
				return high, q.Name()
			}
		}
		return high, ""
	}
	return "", ""
}

func fallbackFinding(s *model.Server) []report.Finding {
	if s.Offers(model.SSLv2) && !s.Offers(model.SSLv3) && !s.Offers(model.TLS10) && !s.Offers(model.TLS11) &&
		!s.Offers(model.TLS12) && !s.Offers(model.TLS13) {
		return []report.Finding{fallback.finding("CRITICAL", "SSLv2 is the only protocol")}
	}
	high, low := fallbackProtocols(s)
	switch high {
	case "ssl3":
		return []report.Finding{fallback.finding("HIGH", "only SSLv3 supported")}
	case "":
		if s.Offers(model.TLS13) {
			return []report.Finding{fallback.finding("OK", "only TLS 1.3 supported")}
		}
		return []report.Finding{fallback.finding("HIGH", "TLS 1.3, 1.2, 1.1, 1.0 not supported")}
	}
	if low == "" {
		str := map[string]string{"tls1_2": "TLS 1.2", "tls1_1": "TLS 1.1", "tls1": "TLS 1"}[high]
		return []report.Finding{fallback.finding("OK", "no protocol below "+str+" offered")}
	}
	v, ok := s.Probes[fallback.id]
	switch {
	case !ok:
		return nil
	case v.Finding == "NOT supported" && poodleFinding(s, tls13Only(s)).Severity == "HIGH":
		// run_ssl_poodle ran before and set POODLE=0
		return []report.Finding{fallback.finding("HIGH", "NOT supported and vulnerable to POODLE SSL")}
	case v.Finding == "Probably oK":
		return []report.Finding{fallback.finding(v.Severity, v.Finding),
			fallback.finding("MEDIUM", "received non-RFC-compliant 'handshake failure' instead of 'inappropriate fallback'")}
	}
	return []report.Finding{fallback.finding(v.Severity, v.Finding)}
}

func sweet32Finding(s *model.Server, t13 bool) report.Finding {
	if t13 {
		return sweet32.shortcut(", TLS 1.3-only servers don't offer ciphers")
	}
	list := set(sweet32Ciphers)
	tls := false
	for _, p := range []model.Protocol{model.TLS12, model.TLS11, model.TLS10, model.SSLv3} {
		if s.Offers(p) && accepts(s, p, list) {
			tls = true
			break
		}
	}
	ssl2 := s.Offers(model.SSLv2) && accepts(s, model.SSLv2, set(sweet32SSLv2Ciphers))
	switch {
	case tls && ssl2:
		return sweet32.finding("LOW", "uses 64 bit block ciphers for SSLv2 and above")
	case tls:
		return sweet32.finding("LOW", "uses 64 bit block ciphers")
	case ssl2:
		return sweet32.finding("LOW", "uses 64 bit block ciphers with SSLv2 only")
	}
	return sweet32.finding("OK", "not vulnerable")
}

func freakFinding(s *model.Server, t13 bool) report.Finding {
	if t13 {
		return freak.shortcut(", TLS 1.3-only server")
	}
	if acceptsHello(s, set(freakExportRSA)) ||
		(s.Offers(model.SSLv2) && accepts(s, model.SSLv2, set(freakExportRSASSLv2))) {
		return freak.finding("CRITICAL", "VULNERABLE, uses EXPORT RSA ciphers")
	}
	// "not vulnerable $addtl_warning" with an empty warning, the trailing space is stripped
	return freak.finding("OK", "not vulnerable")
}

const censys = "https://search.censys.io/search?resource=hosts&virtual_hosts=INCLUDE&q="

func drownFindings(s *model.Server) []report.Finding {
	fp := serverdefaults.RSAFingerprint(s) // RSA_CERT_FINGERPRINT_SHA2
	url := censys + fp
	if s.Offers(model.SSLv2) {
		n := len(s.CiphersFor(model.SSLv2))
		if n == 0 {
			return []report.Finding{{ID: drown.id, Severity: "HIGH", CVE: drown.cve + " CVE-2015-3197", CWE: drown.cwe,
				Finding: "SSLv2 offered, but could not detect a cipher. Make sure you don't use this certificate elsewhere, see " + url}}
		}
		return []report.Finding{drown.finding("CRITICAL", fmt.Sprintf("VULNERABLE, SSLv2 offered with %d ciphers. Make sure you don't use this certificate elsewhere, see %s", n, url))}
	}
	out := []report.Finding{drown.finding("OK", "not vulnerable on this host and port")}
	if fp != "" {
		out = append(out, drownHint.finding("INFO", "Make sure you don't use this certificate elsewhere with SSLv2 enabled services, see "+url))
	} else {
		out = append(out, drownHint.finding("INFO", "no RSA certificate, can't be used with SSLv2 elsewhere"))
	}
	return out
}

func logjamFindings(s *model.Server, t13 bool) []report.Finding {
	if t13 {
		return []report.Finding{logjam.shortcut(", TLS 1.3-only hosts don't support export DH ciphers / downgrades")}
	}
	exportDH := acceptsHello(s, set(logjamExportDH))
	group, bits := s.DHGroupTLS12, s.DHGroupTLS12Bits
	// subret 3 of run_logjam(): no DH key with a TLS 1.2 ClientHello offering all DH ciphers
	noKey := !acceptsHello(s, set(logjamAllDH)) || group == ""
	known := !noKey && !strings.Contains(group, "Unknown")

	var out []report.Finding
	if exportDH {
		out = append(out, logjam.finding("HIGH", "VULNERABLE, uses DH EXPORT ciphers"))
		switch {
		case noKey:
			out = append(out, commonPrimes.bare("OK", "no DH key detected with <= TLS 1.2"))
		case known:
			out = append(out, commonPrime(group, bits))
		default:
			out = append(out, commonPrimes.finding("INFO", "--"))
		}
		return out
	}
	notVuln := logjam.finding("OK", "not vulnerable, no DH EXPORT ciphers,")
	switch {
	case known:
		out = append(out, commonPrime(group, bits), notVuln)
	case noKey:
		out = append(out, notVuln, commonPrimes.finding("OK", "no DH key with <= TLS 1.2"))
	default:
		out = append(out, notVuln)
		if bits <= 1024 {
			// pr_dh_quality() of bits <= 1024: 1 (<= 600), 2 (<= 800) or 3
			sev := "MEDIUM"
			switch {
			case bits <= 600:
				sev = "CRITICAL"
			case bits <= 800:
				sev = "HIGH"
			}
			out = append(out, logjam.finding(sev, fmt.Sprintf("no DH EXPORT ciphers, no common prime but %s has only %d bits,", group, bits)))
		} else {
			out = append(out, commonPrimes.finding("OK", "--"))
		}
	}
	return out
}

// commonPrime is out_common_prime().
func commonPrime(group string, bits int) report.Finding {
	if strings.HasPrefix(group, "ffdhe") && !strings.Contains(group, " ") {
		group = "RFC7919/" + group
	}
	sev := "INFO"
	switch {
	case strings.Contains(group, "ffdhe") && strings.Contains(group, " "):
	case bits <= 800:
		sev = "CRITICAL"
	case bits <= 1024:
		sev = "HIGH"
	case bits <= 1536:
		sev = "LOW"
	}
	return commonPrimes.finding(sev, group)
}

// beastCiphers are the ciphers run_beast() looks for: two byte codes with CBC in the RFC name, without
// SHA256 or SHA384, in cipher-mapping.txt order.
func beastCiphers() []*ciphers.Cipher {
	var out []*ciphers.Cipher
	for _, c := range ciphers.All() {
		if len(c.Bytes) == 2 && strings.Contains(c.RFC, "CBC") && !strings.Contains(c.RFC, "SHA256") &&
			!strings.Contains(c.RFC, "SHA384") {
			out = append(out, c)
		}
	}
	return out
}

func beastFindings(s *model.Server, t13 bool) []report.Finding {
	if t13 || (!s.Offers(model.SSLv3) && !s.Offers(model.TLS10)) {
		return []report.Finding{beast.finding("OK", "not vulnerable, no SSL3 or TLS1")}
	}
	higher := ""
	if s.Offers(model.TLS11) {
		higher += " TLSv1.1"
	}
	if s.Offers(model.TLS12) {
		higher += " TLSv1.2"
	}
	cbc := map[string]*ciphers.Cipher{}
	var mappingOrder []string
	for _, c := range beastCiphers() {
		if s.SizeLimitBug && (c.Code == "c01a" || c.Code == "c01d" || c.Code == "c020") {
			continue // run_beast adds the three SRP suites only without the 128 cipher limit
		}
		cbc[c.Code] = c
		mappingOrder = append(mappingOrder, c.Code)
	}
	var out []report.Finding
	vulnerable := false
	for _, p := range []model.Protocol{model.SSLv3, model.TLS10} {
		if !s.Offers(p) {
			continue
		}
		offered := map[string]bool{}
		var serverOrder []string
		for _, c := range s.CiphersFor(p) {
			if cbc[c.Code] != nil {
				offered[c.Code] = true
				serverOrder = append(serverOrder, c.Code)
			}
		}
		if len(offered) == 0 {
			continue
		}
		// testssl.sh offers the remaining CBC ciphers in cipher-mapping.txt order until the server refuses:
		// a server that picks the cipher returns its own order, otherwise the client's order wins.
		order := serverOrder
		if o := s.Order[p]; o != model.OrderServer && o != model.OrderServerChaCha {
			order = nil
			for _, code := range mappingOrder {
				if offered[code] {
					order = append(order, code)
				}
			}
		}
		var names []string
		for _, code := range order {
			names = append(names, name(cbc[code]))
		}
		vulnerable = true
		id := "BEAST_CBC_TLS1"
		if p == model.SSLv3 {
			id = "BEAST_CBC_SSL3"
		}
		out = append(out, report.Finding{ID: id, Severity: "MEDIUM", CVE: beast.cve, CWE: beast.cwe, Finding: strings.Join(names, " ")})
	}
	switch {
	case !vulnerable:
		// no BEAST finding at all when SSLv3/TLS 1.0 are offered without CBC ciphers
	case higher != "":
		out = append(out, beast.finding("LOW", "VULNERABLE -- but also supports higher protocols "+higher+" (likely mitigated)"))
	default:
		out = append(out, beast.finding("MEDIUM", "VULNERABLE -- and no higher protocols as mitigation supported"))
	}
	return out
}

func lucky13Finding(s *model.Server, t13 bool) report.Finding {
	if t13 {
		return lucky13.shortcut(", no CBC ciphers in TLS 1.3-only servers")
	}
	if acceptsHello(s, set(lucky13CBC1)) || acceptsHello(s, set(lucky13CBC2)) {
		return lucky13.finding("LOW", "potentially vulnerable, uses TLS CBC ciphers")
	}
	return lucky13.finding("OK", "not vulnerable")
}

// winshockAllowed reports whether a curve is one of the three NIST curves Schannel supports. Like testssl.sh
// it matches substrings of "prime256v1 secp384r1 secp521r1".
func winshockAllowed(curve string) bool {
	return strings.Contains(strings.Join(winshockAllowedCurves, " "), curve)
}

// winshockDecided runs run_winshock() up to the server banner and returns its finding, or ok false when
// the banner decides.
func winshockDecided(s *model.Server, t13 bool) (report.Finding, bool) {
	switch {
	case t13:
		return winshock.shortcut("- TLS 1.3-only host"), true
	case s.Offers(model.TLS13):
		return winshock.finding("OK", "not vulnerable"), true
	case acceptsHello(s, set(winshockARIA, winshockChaChaCCM)),
		acceptsHello(s, set(winshockCamellia, winshockMoreExcluded)),
		acceptsHello(s, set(winshockFixed)):
		return winshock.finding("OK", "not vulnerable"), true
	}
	for _, c := range s.ECDHECurves {
		if !winshockAllowed(c) {
			return winshock.finding("OK", "not vulnerable  - curve "+c+" detected"), true
		}
	}
	// The check for the encrypt-then-mac and max fragment length extensions can't match: testssl.sh matches
	// "name/#number" against the bare names. Ported as is: no shortcut here.
	if s.Service != "HTTP" && s.Port != 3389 {
		return winshock.finding("OK", "not vulnerable - no HTTP or RDP"), true
	}
	if s.Service != "HTTP" {
		return winshock.bare("CRITICAL", "probably vulnerable (NOT OK)  - check patches locally to confirm"), true
	}
	return report.Finding{}, false
}

func winshockNeedsProbe(s *model.Server) bool {
	if _, ok := winshockDecided(s, tls13Only(s)); ok {
		return false
	}
	return s.HTTPHeaders && strings.Contains(s.HTTPServer, "Microsoft-HTTPAPI/2.0")
}

func winshockFindings(s *model.Server, t13 bool) []report.Finding {
	if f, ok := winshockDecided(s, t13); ok {
		return []report.Finding{f}
	}
	// "... (NOT OK) $check_patches", which begins with a space: two of them
	const patches = "  - check patches locally to confirm"
	switch {
	case !s.HTTPHeaders:
		return []report.Finding{winshock.finding("WARN", "check failed, connect problem")}
	case strings.Contains(s.HTTPServer, "Microsoft-IIS/8.5"):
		return []report.Finding{winshock.bare("CRITICAL", "probably vulnerable (NOT OK)"+patches)}
	case strings.Contains(s.HTTPServer, "Microsoft-IIS/8.0"):
		return []report.Finding{winshock.bare("CRITICAL", "likely vulnerable (NOT OK)"+patches)}
	case strings.Contains(s.HTTPServer, "Microsoft-HTTPAPI/2.0"):
		if v, ok := s.Probes[winshock.id]; ok {
			if v.Severity == "OK" { // only "not vulnerable" carries the CVE and CWE
				return []report.Finding{winshock.finding(v.Severity, v.Finding)}
			}
			return []report.Finding{winshock.bare(v.Severity, v.Finding)}
		}
		return nil
	}
	return []report.Finding{winshock.finding("OK", "not vulnerable - doesn't seem to be IIS 8.x")}
}

func rc4Finding(s *model.Server, t13 bool) report.Finding {
	if t13 {
		return rc4.shortcut(", no RC4 support in TLS 1.3 only servers")
	}
	found := map[string]bool{}
	for _, c := range s.Ciphers {
		if c.Protocol == model.TLS13 || (c.Protocol == model.SSLv2 && !s.Offers(model.SSLv2)) {
			continue
		}
		if ci, ok := ciphers.ByCode(c.Code); ok && strings.Contains(ci.RFC, "RC4") {
			found[ci.Code] = true
		}
	}
	if len(found) == 0 {
		return rc4.finding("OK", "not vulnerable")
	}
	var names []string
	for _, c := range ciphers.All() {
		if found[c.Code] && strings.Contains(c.RFC, "RC4") {
			names = append(names, name(c))
		}
	}
	return rc4.finding("HIGH", "VULNERABLE, Detected ciphers: "+strings.Join(names, " "))
}

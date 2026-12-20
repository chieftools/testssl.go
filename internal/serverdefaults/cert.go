// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package serverdefaults

import (
	"bytes"
	"crypto/x509"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"go.chief.tools/testssl.go/internal/ciphers"
	"go.chief.tools/testssl.go/internal/model"
	"go.chief.tools/testssl.go/internal/report"
)

const secsADay = 86400

// certInfo is certificate_info for certificate number n (1-based) of total. It also fills r with what the
// certificate means for the rating.
func certInfo(s *model.Server, mc *model.Cert, n, total int, opt Options, r *CertRating) []report.Finding {
	postfix := ""
	if total > 1 {
		postfix = fmt.Sprintf(" <hostCert#%d>", n)
	}
	var out []report.Finding
	add := func(id, sev, text string) { out = append(out, finding(id+postfix, sev, text)) }
	setCap := func(grade, reason string) { r.Caps = append(r.Caps, Cap{grade, reason}) }
	c, err := parse(mc.DER)
	if err != nil {
		return nil
	}
	http := s.Service == "HTTP"

	sev, text := c.sigAlgo()
	add("cert_signatureAlgorithm", sev, text)
	switch {
	case strings.HasSuffix(text, "SHA1") || strings.HasPrefix(text, "SHA1 "):
		setCap("T", "Uses SHA1 algorithm")
	case text == "MD2" || text == "MD5":
		setCap("F", "Supports a insecure signature ("+text+")")
	}
	sev, text = keySize(c)
	add("cert_keySize", sev, text)
	if algo, bits, detail := c.key(); algo != "" {
		r.KeyAlgo, r.KeyBits = algo, bits // set_key_str_score
		if algo == "RSA" && detail == " (exponent is 1)" {
			setCap("F", "RSA certificate uses exponent of 1")
		}
	}
	keyUsage(c, certTypes(s, c), add)
	if eku := c.extKeyUsage(); eku == "" {
		add("cert_extKeyUsage", "INFO", "No server extended key usage information")
	} else if !strings.Contains(eku, "TLS Web Server Authentication") && !strings.Contains(eku, "Any Extended Key Usage") {
		add("cert_extKeyUsage", "HIGH", "Certificate incorrectly used for TLS Web Server Authentication: '"+eku+"'")
	} else {
		add("cert_extKeyUsage", "INFO", eku)
	}

	serial := serialHex(c.x)
	add("cert_serialNumber", "INFO", serial)
	switch l := len(serial) / 2; {
	case l > 20:
		add("cert_serialNumberLen", "LOW", fmt.Sprintf("%d is too long", l))
	case l < 8 && http:
		add("cert_serialNumberLen", "LOW", fmt.Sprintf("%d is not enough entropy", l))
	default:
		add("cert_serialNumberLen", "INFO", strconv.Itoa(l))
	}
	add("cert_fingerprintSHA1", "INFO", fingerprint(c.der, "sha1"))
	add("cert_fingerprintSHA256", "INFO", fingerprint(c.der, "sha256"))
	add("cert", "INFO", pemOneLine(c.der))

	cn := c.cn()
	if cn == "" {
		add("cert_commonName", "INFO", "no CN field in subject")
		cn = "no CN field in subject"
	} else {
		add("cert_commonName", "OK", cn)
	}
	sniUsed := !mc.NoSNI
	cnNoSNI := ""
	if sniUsed && s.NoSNICert != nil {
		if cnNoSNI = noSNICN(s.NoSNICert); cnNoSNI == "" {
			cnNoSNI = "no CN field in subject"
		}
	}
	switch {
	case !sniUsed || strings.ToUpper(cnNoSNI) == strings.ToUpper(cn):
		add("cert_commonName_wo_SNI", "INFO", cn)
	case cnNoSNI == "":
		text := "request w/o SNI didn't succeed"
		if strings.HasPrefix(c.sigOID.String(), "1.2.840.10045.4.") { // OpenSSL's name starts with ecdsa-with
			text += ", usual for EC certificates"
		}
		add("cert_commonName_wo_SNI", "INFO", text)
	default:
		add("cert_commonName_wo_SNI", "INFO", cnNoSNI)
	}

	var sans []string
	for _, sn := range c.sans {
		if sn.kind == "othername" {
			continue
		}
		for _, part := range strings.Split(sn.value, ",") {
			if part = strings.TrimLeft(part, " "); part != "" {
				sans = append(sans, part)
			}
		}
	}
	switch {
	case len(sans) > 0:
		add("cert_subjectAltName", "INFO", strings.Join(sans, " "))
	case http:
		add("cert_subjectAltName", "HIGH", "No SAN, browsers are complaining")
	default:
		add("cert_subjectAltName", "MEDIUM", "Providing no SAN is deprecated")
	}

	issuerCN := awkField(c.issuer, "CN=", 1)
	issuerO := awkField(c.issuer, "O=", 1)
	issuerC := awkField(c.issuer, " C=", 1)
	issuerDC := awkField(c.issuer, "DC=", 1)

	trusted, sniTrust := trust(s, c, sniUsed, cnNoSNI, http, postfix)
	out = append(out, trusted...)
	if sniTrust%128 == 0 {
		setCap("M", "Domain name mismatch")
	}

	var untrusted []*x509.Certificate
	for _, der := range mc.Intermediates {
		if ic, err := x509.ParseCertificate(der); err == nil {
			untrusted = append(untrusted, ic)
		}
	}
	goodBundle := false // testssl.sh's GOOD_CA_BUNDLE is set: a root store verified the chain
	if regexp.MustCompile(`^TrustCor Systems`).MatchString(issuerO) {
		add("cert_chain_of_trust", "CRITICAL", "Issuer removed from one or more root stores ("+issuerO+")")
		setCap("T", "Untrusted certificate chain")
	} else {
		sev, text, caps, good := chainOfTrust(c.x, untrusted, s.ScanTime)
		add("cert_chain_of_trust", sev, text)
		r.Caps = append(r.Caps, caps...)
		goodBundle = good
	}

	if isEV(c) {
		add("cert_certificatePolicies_EV", "OK", "yes")
	} else {
		add("cert_certificatePolicies_EV", "INFO", "no")
	}

	if expiration(c, issuerO, s.ScanTime, opt, add) {
		setCap("T", "Certificate expired")
	}

	if vis := c.etsiVisibility(); len(vis) == 0 {
		add("cert_eTLS", "INFO", "not present")
	} else {
		for _, v := range vis {
			add("cert_eTLS", "INFO", v)
		}
	}

	// the revocation lookups of the CRL and OCSP URIs (cert_crlRevoked, cert_ocspRevoked) need --phone-out;
	// their results are measured facts
	if mc.Revoked {
		setCap("T", "Certificate revoked")
	} else if mc.RevocationIssue != "" {
		setCap("T", "Issues with certificate "+mc.RevocationIssue)
	}
	if len(c.x.CRLDistributionPoints) == 0 {
		add("cert_crlDistributionPoints", "INFO", "--")
	} else {
		add("cert_crlDistributionPoints", "INFO", strings.Join(c.x.CRLDistributionPoints, " "))
	}
	if len(c.x.OCSPServer) == 0 {
		add("cert_ocspURL", "INFO", "--")
	} else {
		add("cert_ocspURL", "INFO", strings.Join(c.x.OCSPServer, " "))
	}
	if len(c.x.OCSPServer) == 0 && len(c.x.CRLDistributionPoints) == 0 {
		add("cert_revocation", "HIGH", "Neither CRL nor OCSP URI provided")
	}

	stapled := false
	switch {
	case mc.Staple == "" && len(c.x.OCSPServer) > 0:
		add("OCSP_stapling", "LOW", "not offered")
	case mc.Staple == "":
		add("OCSP_stapling", "INFO", "not offered")
	case mc.Staple == "successful":
		add("OCSP_stapling", "OK", "offered")
		stapled = true
		v := mc.StapleRevoked
		if mc.StapleDER != nil {
			v = stapleVerdict(c.x, untrusted, mc.StapleDER, goodBundle)
		}
		if v != nil {
			add("cert_ocspRevoked", v.Severity, v.Finding)
			if v.Finding == "revoked" {
				setCap("T", "Certificate revoked")
			}
		}
	default:
		add("OCSP_stapling", "WARN", "stapled OCSP response contained an error response from OCSP responder: "+strings.TrimPrefix(mc.Staple, "error: "))
	}
	switch {
	case !c.mustStaple():
		add("cert_mustStapleExtension", "INFO", "--")
	case stapled:
		add("cert_mustStapleExtension", "OK", "supported")
	default:
		add("cert_mustStapleExtension", "HIGH", "extension detected but no OCSP stapling provided")
	}

	// The CAA lookup is skipped for a URI without letters (an IP address), except for a few public resolvers.
	// Otherwise get_caa_rrecord returns nothing under --nodns, the only mode testssl.go has.
	uri := s.URI
	if _, after, ok := strings.Cut(uri, "//"); ok { // ${URI#*//}
		uri = after
	}
	if !hasLetter.MatchString(uri) && !caaAvoidComplaints.MatchString(uri) {
		add("DNS_CAArecord", "INFO", "not checked IP address scan, no domain to query")
	} else {
		add("DNS_CAArecord", "INFO", "check skipped as instructed")
	}

	ct := mc.CTSource
	if bytes.Contains(mc.StapleDER, oidOCSPSCTDER) {
		ct = "OCSP extension"
	}
	if _, ok := c.hasExtension(oidSCT); ok {
		ct = "certificate extension"
	}
	switch {
	case strings.Contains(ct, "extension"):
		add("certificate_transparency", "OK", "yes ("+ct+")")
	case !http && s.ClientAuth != "required":
		add("certificate_transparency", "INFO", "N/A")
	default:
		add("certificate_transparency", "INFO", "--")
	}

	add("certs_countServer", "INFO", strconv.Itoa(len(mc.Intermediates)+1))
	if orderingProblem(c.x, mc.Intermediates) {
		add("certs_list_ordering_problem", "LOW", "yes")
	} else {
		add("certs_list_ordering_problem", "INFO", "no")
	}

	// cn still carries get_cn_from_cert's trailing space, so this comparison only matches a subject without CN
	if issuerCN == cn {
		add("cert_caIssuers", "CRITICAL", "selfsigned")
		setCap("T", "Self-signed certificate")
	} else {
		text := issuerCN
		if issuerO == "" && issuerDC != "" {
			for _, dc := range strings.Fields(issuerDC) {
				if issuerO == "" {
					issuerO = dc
				} else {
					issuerO = dc + "." + issuerO
				}
			}
		}
		if issuerO != "" {
			text += " (" + issuerO
			if issuerC != "" {
				text += " from " + issuerC
			}
			text += ")"
		}
		add("cert_caIssuers", "INFO", text)
	}

	badOCSP := 0
	for i, der := range mc.Intermediates {
		ic, err := parse(der)
		if err != nil {
			continue
		}
		id := fmt.Sprintf(" <#%d>", i+1)
		add("intermediate_cert"+id, "INFO", pemOneLine(der))
		add("intermediate_cert_fingerprintSHA256"+id, "INFO", fingerprint(der, "sha256"))
		add("intermediate_cert_notBefore"+id, "INFO", ic.x.NotBefore.UTC().Format(dateFormat))
		sev, text := "OK", "ok > 40 days"
		switch left := ic.x.NotAfter.Sub(s.ScanTime); {
		case left <= time.Second:
			sev, text = "CRITICAL", "expired!"
		case left <= 20*secsADay*time.Second:
			sev, text = "HIGH", "expires <= 20 days"
		case left <= 40*secsADay*time.Second:
			sev, text = "MEDIUM", "expires <= 40 days"
		}
		add("intermediate_cert_notAfter"+id, sev, ic.x.NotAfter.UTC().Format(dateFormat))
		add("intermediate_cert_expiration"+id, sev, text)
		icn, iss := chainNames(ic)
		add("intermediate_cert_chain"+id, "INFO", icn+" <-- "+iss)
		if badOCSP == 0 && strings.Contains(ic.extKeyUsage(), "OCSP Signing") {
			badOCSP = i + 1
		}
	}
	if badOCSP != 0 {
		add("intermediate_cert_badOCSP", "MEDIUM", fmt.Sprintf("NOT ok is intermediate certificate %d", badOCSP))
	} else {
		add("intermediate_cert_badOCSP", "OK", "intermediate certificate(s) is/are ok")
	}
	return out
}

const dateFormat = "2006-01-02 15:04"

// finding applies fileout's cleanup: double quotes become single quotes, newlines spaces, and leading and
// trailing white space goes. PEM certificates keep their line feeds, see pemOneLine.
func finding(id, sev, text string) report.Finding {
	if strings.HasPrefix(text, "-----BEGIN ") {
		return report.Finding{ID: id, Severity: sev, Finding: text}
	}
	text = strings.ReplaceAll(text, `"`, "'")
	text = strings.TrimSpace(strings.ReplaceAll(strings.TrimSuffix(text, "\n"), "\n", " "))
	return report.Finding{ID: id, Severity: sev, Finding: text}
}

func keySize(c *cert) (sev, text string) {
	algo, bits, detail := c.key()
	var msg string
	switch algo {
	case "EC":
		msg = fmt.Sprintf("EC %d bits", bits)
		switch {
		case bits <= 110:
			sev = "CRITICAL"
		case bits <= 123:
			sev = "HIGH"
		case bits <= 163:
			sev = "MEDIUM"
		case bits <= 224:
			sev = "INFO"
		case bits <= 533:
			sev = "OK"
		default:
			sev, msg = "DEBUG", fmt.Sprintf(" EC %d bits (not expected)", bits)
		}
	case "RSA", "DSA", "DH":
		msg = fmt.Sprintf("%s %d bits", algo, bits)
		switch {
		case bits <= 512:
			sev = "CRITICAL"
		case bits <= 768:
			sev = "HIGH"
		case bits <= 1024:
			sev = "MEDIUM"
		case bits <= 2048:
			sev = "INFO"
		case bits <= 4096:
			sev = "OK"
		default:
			sev, msg = "WARN", msg+" (Odd)"
		}
	case "EdDSA", "ML-DSA", "SLH-DSA":
		return "OK", algo + " " + c.keyName()
	default:
		return "WARN", fmt.Sprintf("Server keys %d bits, unknown public key algorithm %s", bits, c.keyOID)
	}
	if algo == "RSA" && strings.HasSuffix(detail, "(exponent is 1)") {
		sev = "CRITICAL"
	}
	return sev, msg + detail
}

// certTypes are the kinds of handshake testssl.sh got this certificate with (previous_hostcert_type): they
// decide which key usages the certificate needs.
func certTypes(s *model.Server, c *cert) map[string]bool {
	types := map[string]bool{}
	algo, _, _ := c.key()
	for _, oc := range s.Ciphers {
		ci, ok := ciphers.ByCode(oc.Code)
		if !ok {
			continue
		}
		rfc := ci.RFC
		switch {
		case strings.Contains(rfc, "_anon_"):
			// no certificate: testssl.sh's handshakes for the certificates offer aRSA:eRSA:aDSS:aDH:aECDH:aECDSA,
			// where aDH and aECDH are the fixed (EC)DH suites
		case oc.Protocol == model.TLS13:
			switch algo {
			case "RSA":
				types["RSASig"] = true
			case "EC":
				types["ECDSA"] = true
			case "EdDSA":
				types["EdDSA"] = true
			}
		case algo == "RSA" && (strings.HasPrefix(rfc, "TLS_DHE_RSA_") || strings.HasPrefix(rfc, "TLS_ECDHE_RSA_")):
			types["RSASig"] = true
		case algo == "RSA" && (strings.HasPrefix(rfc, "TLS_RSA_") || strings.HasPrefix(rfc, "SSL_")):
			types["RSAKMK"] = true
		case algo == "DSA" && strings.HasPrefix(rfc, "TLS_DHE_DSS_"):
			types["DSA"] = true
		case algo == "EC" && strings.HasPrefix(rfc, "TLS_ECDHE_ECDSA_"):
			types["ECDSA"] = true
		case algo == "EC" && strings.HasPrefix(rfc, "TLS_ECDH_"):
			types["ECDH"] = true
		case algo == "DH" && strings.HasPrefix(rfc, "TLS_DH_"):
			types["DH"] = true
		}
	}
	return types
}

func keyUsage(c *cert, types map[string]bool, add func(id, sev, text string)) {
	ku := c.keyUsage()
	if ku == "" {
		add("cert_keyUsage", "INFO", "No server key usage information")
		return
	}
	ok := true
	if (types["RSASig"] || types["DSA"] || types["ECDSA"] || types["EdDSA"]) && !strings.Contains(ku, "Digital Signature") {
		add("cert_keyUsage", "HIGH", "Certificate incorrectly used for digital signatures: '"+ku+"'")
		ok = false
	}
	if types["RSAKMK"] && !strings.Contains(ku, "Key Encipherment") {
		add("cert_keyUsage", "HIGH", "Certificate incorrectly used for key encipherment: '"+ku+"'")
		ok = false
	}
	if (types["DH"] || types["ECDH"]) && !strings.Contains(ku, "Key Agreement") {
		add("cert_keyUsage", "HIGH", "Certificate incorrectly used for key agreement: '"+ku+"'")
		ok = false
	}
	if ok {
		add("cert_keyUsage", "INFO", ku)
	}
}

// serialHex is `openssl x509 -serial`: the magnitude in upper case hex, two digits per byte.
func serialHex(x *x509.Certificate) string {
	b := x.SerialNumber.Bytes()
	if len(b) == 0 {
		b = []byte{0}
	}
	h := fmt.Sprintf("%X", b)
	if x.SerialNumber.Sign() < 0 {
		h = "-" + h
	}
	return h
}

// noSNICN is get_cn_from_cert for the certificate sent without SNI.
func noSNICN(id *model.Identity) string {
	var b strings.Builder
	for _, cn := range id.CNs {
		b.WriteString(cn + " ")
	}
	return b.String()
}

// evPolicies are the policy OIDs certificate_info takes as extended validation when they come first.
var evPolicies = map[string]bool{
	"2.23.140.1.1": true, "2.16.840.1.114028.10.1.2": true, "2.16.840.1.114412.1.3.0.2": true,
	"2.16.840.1.114412.2.1": true, "2.16.578.1.26.1.3.3": true, "1.3.6.1.4.1.17326.10.14.2.1.2": true,
	"1.3.6.1.4.1.17326.10.8.12.1.2": true, "1.3.6.1.4.1.38064.1.3.1.4": true, "1.3.6.1.4.1.13177.10.1.3.10": true,
}

var (
	hasLetter = regexp.MustCompile(`[a-zA-Z]`)
	// certificate_info's avoid_complaints: public resolvers whose CAA records are looked up anyway
	caaAvoidComplaints = regexp.MustCompile(`^(1\.1\.1\.1|1\.0\.0\.1|8\.8\.8\.8|8\.8\.4\.4|9\.9\.9\.9)$`)
)

var evIssuer = regexp.MustCompile(`Extended Validation|Extended Validated|EV SSL|EV CA|EV TLS`)

func isEV(c *cert) bool {
	if evIssuer.MatchString(strings.Join(c.issuer, "\n")) {
		return true
	}
	return len(c.x.PolicyIdentifiers) > 0 && evPolicies[c.x.PolicyIdentifiers[0].String()]
}

// expiration writes cert_expirationStatus, cert_notBefore, cert_notAfter and cert_extlifeSpan, and reports
// whether the certificate has expired.
func expiration(c *cert, issuerO string, now time.Time, opt Options, add func(id, sev, text string)) (expired bool) {
	start := c.x.NotBefore.UTC().Truncate(time.Minute)
	end := c.x.NotAfter.UTC().Truncate(time.Minute)
	days2expire := int64(end.Sub(now).Seconds()) / secsADay
	diff := int64(end.Sub(start).Seconds())
	warn1, warn2 := opt.DaysWarn1, opt.DaysWarn2
	if regexp.MustCompile(`^Let.s Encrypt`).MatchString(issuerO) {
		warn1, warn2 = warn1/2, warn2/2
	}
	// `openssl x509 -checkend N` says the certificate will expire when notAfter is not after now+N
	willExpire := func(secs int64) bool { return !c.x.NotAfter.After(now.Add(time.Duration(secs) * time.Second)) }
	sev, text := "OK", ""
	switch {
	case willExpire(1):
		sev, text, expired = "CRITICAL", "expired", true
	case diff > 0 && diff <= secsADay*int64(opt.DaysValidShortLived):
		if diff > secsADay && willExpire(secsADay) {
			sev, text = "HIGH", "short-lived cert, expires < 24h"
		} else {
			text = fmt.Sprintf("short-lived cert (%d days)", days2expire)
		}
	case !willExpire(secsADay * int64(warn2)):
		if !willExpire(secsADay * int64(warn1)) {
			text = fmt.Sprintf("%d >= %d days", days2expire, warn1)
		} else {
			sev, text = "MEDIUM", fmt.Sprintf("expires < %d days (%d)", warn1, days2expire)
		}
	default:
		sev, text = "HIGH", fmt.Sprintf("expires < %d days (%d)", warn2, days2expire)
	}
	add("cert_expirationStatus", sev, text)
	add("cert_notBefore", "INFO", start.Format(dateFormat))
	add("cert_notAfter", sev, end.Format(dateFormat))

	days := diff / secsADay
	switch {
	case diff >= secsADay*365*10:
		add("cert_extlifeSpan", "HIGH", fmt.Sprintf("%d days", days))
	case diff >= secsADay*365*5:
		add("cert_extlifeSpan", "MEDIUM", fmt.Sprintf("%d days", days))
	case diff >= secsADay*398+1:
		// the 825 day rule below this one in testssl.sh can't be reached: 825 days are more than 398
		if start.Unix() >= 1598918400 {
			add("cert_extlifeSpan", "MEDIUM", fmt.Sprintf("%d > 398 days", days))
		} else {
			add("cert_extlifeSpan", "INFO", fmt.Sprintf("%d =< 398 days", days))
		}
	default:
		add("cert_extlifeSpan", "OK", "certificate has no extended life time according to browser forum")
	}
	return expired
}

// orderingProblem: some certificate the server sent isn't the issuer of the one before it.
func orderingProblem(leaf *x509.Certificate, intermediates [][]byte) bool {
	prevIssuer := canonicalName(leaf.RawIssuer)
	for _, der := range intermediates {
		ic, err := x509.ParseCertificate(der)
		if err != nil {
			continue
		}
		if canonicalName(ic.RawSubject) != prevIssuer {
			return true
		}
		prevIssuer = canonicalName(ic.RawIssuer)
	}
	return false
}

// chainNames are the CN and issuer CN of an intermediate certificate, read the way certificate_info reads
// them from `openssl x509 -text`: lines containing "CN" in the subject block and the 5 lines after
// "Subject:", and in the 7 lines after "Issuer:", which can run into the validity and subject lines.
func chainNames(c *cert) (cn, issuerCN string) {
	text := []string{"Issuer:"}
	text = append(text, c.issuer...)
	text = append(text, "Validity", "Not Before: x", "Not After : x", "Subject:")
	text = append(text, c.subject...)
	text = append(text, "Subject Public Key Info:", "Public Key Algorithm: x", "x", "x", "x", "x", "x", "x", "x")
	window := func(marker string, n int) []string {
		for i, l := range text {
			if strings.Contains(l, marker) {
				end := min(i+n+1, len(text))
				return text[i:end]
			}
		}
		return nil
	}
	cn = awkField(window("Subject:", 5), "CN", -1)
	issuerCN = awkField(window("Issuer:", 7), "CN", -1)
	if cn == "" {
		cn = "FIXME: cn error"
	}
	if issuerCN == "" {
		issuerCN = "FIXME: issuer_CN error"
	}
	return cn, issuerCN
}

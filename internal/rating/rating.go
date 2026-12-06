// Package rating computes the "rating" section of the report, a port of testssl.sh's run_rating() and the
// set_grade_cap/set_grade_warning/set_key_str_score/set_ciph_str_score calls spread over testssl.sh.
//
// testssl.sh collects grade caps as a side effect of its checks. Here they are derived from the model in the
// order testssl.sh would set them, which matters because a T or M cap overrides any cap set before it.
package rating

import (
	"sort"
	"strconv"

	"github.com/chieftools/testssl.go/internal/cipherlists"
	"github.com/chieftools/testssl.go/internal/ciphers"
	"github.com/chieftools/testssl.go/internal/fs"
	"github.com/chieftools/testssl.go/internal/model"
	"github.com/chieftools/testssl.go/internal/report"
)

const (
	Spec = "SSL Labs's 'SSL Server Rating Guide' (version 2009r from 2025-05-16)"
	Doc  = "https://github.com/ssllabs/research/wiki/SSL-Server-Rating-Guide"
)

type state struct {
	cap         string
	reasons     []string
	warnings    []string
	keyExch     int
	ciphBest    int
	ciphWorst   int
	sawAnyCiphr bool
}

func (st *state) setCap(grade, reason string) {
	st.reasons = append(st.reasons, "Grade capped to "+grade+". "+reason)
	// T and M are hard caps and always set, otherwise only the lowest cap counts. This mirrors the string
	// comparison in set_grade_cap, including that a later F..A cap never replaces a T or M.
	if grade == "T" || grade == "M" || !(st.cap > grade) {
		st.cap = grade
	}
}

func (st *state) warn(w string) { st.warnings = append(st.warnings, w) }

// set_key_str_score
func (st *state) keyScore(algo string, size int) {
	switch algo {
	case "EC", "EdDSA":
		switch {
		case size < 110 && st.keyExch >= 20:
			st.keyExch = 20
		case size < 123 && st.keyExch >= 40:
			st.keyExch = 40
		case size < 163 && st.keyExch >= 80:
			st.keyExch = 80
		case size < 225 && st.keyExch >= 90:
			st.keyExch = 90
		}
	// run_logjam calls set_key_str_score "DHE" with the DH group size, but set_key_str_score has no case for
	// "DHE", so the DH group never changes the score. The corpus confirms this (2,371 of 2,371 key exchange
	// scores match without it), so it is left out here as well.
	case "RSA", "DSA", "DH":
		switch {
		case size < 512 && st.keyExch >= 20:
			st.keyExch = 20
		case size < 1024 && st.keyExch >= 40:
			st.keyExch = 40
		case size < 2048 && st.keyExch >= 80:
			st.keyExch = 80
		case size < 4096 && st.keyExch >= 90:
			st.keyExch = 90
		}
	case "ML-DSA":
		if size < 4032 && st.keyExch >= 90 {
			st.keyExch = 90
		}
	case "SLH-DSA":
		if size < 48 && st.keyExch >= 90 {
			st.keyExch = 90
		}
	}
}

// set_ciph_str_score
func (st *state) ciphScore(c *ciphers.Cipher) {
	size := c.Bits
	st.sawAnyCiphr = true
	if size > st.ciphBest {
		st.ciphBest = size
	}
	if size < st.ciphWorst {
		st.ciphWorst = size
	}
	if size < 112 || c.NoEnc {
		st.setCap("F", "Using cipher suites weaker than 112 bits")
	}
}

// collect replays the rating side effects of testssl.sh's checks in the order of a default run.
func collect(s *model.Server) *state {
	st := &state{keyExch: 100, ciphWorst: 100000}

	// run_protocols
	if s.Offers(model.SSLv2) {
		st.setCap("F", "SSLv2 is offered")
	}
	if s.Offers(model.SSLv3) {
		st.setCap("B", "SSLv3 is offered")
	}
	if s.Offers(model.TLS10) {
		st.setCap("B", "TLS 1.0 offered")
	}
	if s.Offers(model.TLS11) {
		st.setCap("B", "TLS 1.1 offered")
	}
	switch s.TLS12 {
	case model.TLS12NotOffered:
		if !s.Offers(model.TLS13) {
			st.setCap("C", "TLS 1.2 or TLS 1.3 are not offered")
		}
	case model.TLS12Downgraded:
		st.setCap("C", "TLS 1.2 is not offered")
	}
	if s.TLS13Missing || s.Protocols[model.TLS13] == model.NotOffered {
		st.warn("TLS 1.3 is not supported")
	}

	// run_cipherlists. The "No AEAD ciphers offered" cap of sub_cipherlists can't trigger in testssl.sh: none
	// of the cipher lists it tests contains "AEAD", so it is left out here.
	if cipherlists.Offered(s, "EXPORT") {
		st.setCap("F", "Export suite offered")
	}

	// run_server_preference lists every offered cipher with neat_list, which records its strength.
	for _, oc := range s.Ciphers {
		if c, ok := ciphers.ByCode(oc.Code); ok {
			st.ciphScore(c)
		}
	}

	// run_fs
	if !fs.Offered(s) {
		st.setCap("B", "Forward Secrecy (FS) is not supported")
	}

	// run_server_defaults, per certificate
	for _, c := range s.Certs {
		for _, ti := range c.TrustIssues {
			st.setCap(ti.Cap, "Issues with chain of trust "+ti.Code)
		}
		if c.SigSHA1 {
			st.setCap("T", "Uses SHA1 algorithm")
		}
		if c.SigMD2 {
			st.setCap("F", "Supports a insecure signature (MD2)")
		}
		if c.SigMD5 {
			st.setCap("F", "Supports a insecure signature (MD5)")
		}
		if c.KeyAlgo != "" {
			st.keyScore(c.KeyAlgo, c.KeyBits)
		}
		if c.RSAExponent1 {
			st.setCap("F", "RSA certificate uses exponent of 1")
		}
		if c.NameMismatch {
			st.setCap("M", "Domain name mismatch")
		}
		if c.IssuerRemoved {
			st.setCap("T", "Untrusted certificate chain")
		}
		if c.Expired {
			st.setCap("T", "Certificate expired")
		}
		if c.SelfSigned {
			st.setCap("T", "Self-signed certificate")
		}
		if c.Revoked {
			st.setCap("T", "Certificate revoked")
		} else if c.RevocationIssue != "" {
			st.setCap("T", "Issues with certificate "+c.RevocationIssue)
		}
	}

	// run_http_header
	if s.HSTS != model.HSTSOK {
		st.warn(string(s.HSTS))
	}
	if s.HPKPProblem {
		st.setCap("A", "Problems with HTTP Public Key Pinning (HPKP)")
	}

	// vulnerabilities, in the order of a default run
	if s.Heartbleed {
		st.setCap("F", "Vulnerable to Heartbleed")
	}
	if s.CCSInjection {
		st.setCap("F", "Vulnerable to CCS injection")
	}
	if s.Ticketbleed {
		st.setCap("F", "Vulnerable to Ticketbleed")
	}
	if s.ROBOT {
		st.setCap("F", "Vulnerable to ROBOT")
	}
	if s.InsecureRenego {
		st.warn("Secure renegotiation is not supported")
	}
	if s.CRIME {
		st.setCap("C", "Vulnerable to CRIME")
	}
	if s.POODLE {
		st.setCap("C", "Vulnerable to POODLE")
	}
	// run_sweet32 only sets "$tls1_1_vulnerable" when testing with openssl (--ssl-native), never with sockets,
	// the default. The "Uses 64 bit block ciphers with TLS 1.1" cap therefore never shows up in a default run.
	if s.DROWN {
		st.setCap("F", "Vulnerable to DROWN")
	}
	if s.BEASTUnmitigated {
		st.setCap("B", "Vulnerable to BEAST")
	}
	if rc4OnTLS11(s) {
		st.setCap("C", "RC4 ciphers offered on TLS 1.1")
	}
	if s.RC4Offered {
		st.setCap("B", "RC4 ciphers offered")
	}
	return st
}

func rc4OnTLS11(s *model.Server) bool {
	for _, oc := range s.Ciphers {
		if oc.Protocol != model.TLS11 {
			continue
		}
		if c, ok := ciphers.ByCode(oc.Code); ok && len(c.Enc) >= 3 && c.Enc[:3] == "RC4" {
			return true
		}
	}
	return false
}

func info(id, finding string) report.Finding {
	return report.Finding{ID: id, Severity: "INFO", Finding: finding}
}

// Rate returns the findings of the rating section.
func Rate(s *model.Server) []report.Finding {
	st := collect(s)
	if s.StartTLS {
		st.setCap("T", "STARTTLS is prone to MITM downgrade attacks. A secure TLS upgrade can only be ensured client-side. As per RFC 8314 you should use implicit TLS rather than STARTTLS. For SMTP (port 25) and SIEVE this is not possible.")
	}

	out := []report.Finding{info("rating_spec", Spec), info("rating_doc", Doc)}

	if st.cap == "F" || st.cap == "T" || st.cap == "M" {
		for _, id := range []string{"protocol_support_score", "protocol_support_score_weighted", "key_exchange_score",
			"key_exchange_score_weighted", "cipher_strength_score", "cipher_strength_score_weighted", "final_score"} {
			out = append(out, info(id, "0"))
		}
		out = append(out, report.Finding{ID: "overall_grade", Severity: "CRITICAL", Finding: st.cap})
		return appendReasons(out, st)
	}

	// Category 1, protocol support
	var c1Best, c1Worst int
	switch {
	case s.Offers(model.TLS13) || s.Offers(model.TLS12):
		c1Best = 100
	case s.Offers(model.TLS11):
		c1Best = 95
	case s.Offers(model.TLS10):
		c1Best = 90
	case s.Offers(model.SSLv3):
		c1Best = 80
		st.setCap("F", "SSLv3 is the best protocol offered")
	}
	switch {
	case s.Offers(model.SSLv2):
		c1Worst = 0
	case s.Offers(model.SSLv3):
		c1Worst = 80
	case s.Offers(model.TLS10):
		c1Worst = 90
	case s.Offers(model.TLS11):
		c1Worst = 95
	default:
		c1Worst = 100
	}
	c1 := (c1Best + c1Worst) / 2
	c1w := c1 * 30 / 100

	// Category 2, key exchange
	switch {
	case st.keyExch <= 40:
		st.setCap("F", "Using an insecure public key and/or ephemeral key")
	case st.keyExch <= 80:
		st.setCap("B", "Using a weak public key and/or ephemeral key")
	}
	c2 := st.keyExch
	c2w := c2 * 30 / 100

	// Category 3, cipher strength
	var c3Best, c3Worst int
	switch b := st.ciphBest; {
	case b >= 256:
		c3Best = 100
	case b >= 128:
		c3Best = 80
	case b >= 0:
		c3Best = 20
	}
	switch w := st.ciphWorst; {
	case w > 0 && w < 128:
		c3Worst = 20
	case w >= 128 && w < 256:
		c3Worst = 80
	case w >= 256:
		c3Worst = 100
	}
	c3 := (c3Best + c3Worst) / 2
	c3w := c3 * 40 / 100

	final := c1w + c2w + c3w
	if c1 == 0 || c2 == 0 || c3 == 0 {
		final = 0
	}

	var pre string
	switch {
	case final >= 80:
		pre = "A"
	case final >= 65:
		pre = "B"
	case final >= 50:
		pre = "C"
	case final >= 35:
		pre = "D"
	case final >= 20:
		pre = "E"
	default:
		pre = "F"
	}

	grade := pre
	switch {
	case st.cap != "" && !(pre > st.cap):
		grade = st.cap
	case st.cap == "" && pre == "A":
		grade = "A+"
		if len(st.warnings) > 0 {
			grade = "A-"
		}
	}

	itoa := strconv.Itoa
	out = append(out,
		info("protocol_support_score", itoa(c1)), info("protocol_support_score_weighted", itoa(c1w)),
		info("key_exchange_score", itoa(c2)), info("key_exchange_score_weighted", itoa(c2w)),
		info("cipher_strength_score", itoa(c3)), info("cipher_strength_score_weighted", itoa(c3w)),
		info("final_score", itoa(final)),
		report.Finding{ID: "overall_grade", Severity: gradeSeverity(grade), Finding: grade},
	)
	return appendReasons(out, st)
}

func gradeSeverity(g string) string {
	switch g[:1] {
	case "A":
		return "OK"
	case "B", "C":
		return "MEDIUM"
	case "D", "E":
		return "HIGH"
	}
	return "CRITICAL"
}

// appendReasons writes the reasons sorted with `sort -ru` and the warnings with `sort -u`, as testssl.sh does
// (byte order, the C locale of the container image).
func appendReasons(out []report.Finding, st *state) []report.Finding {
	reasons := uniqSorted(st.reasons)
	for i, j := 0, len(reasons)-1; i < j; i, j = i+1, j-1 {
		reasons[i], reasons[j] = reasons[j], reasons[i]
	}
	for i, r := range reasons {
		out = append(out, info("grade_cap_reason_"+strconv.Itoa(i+1), r))
	}
	for i, w := range uniqSorted(st.warnings) {
		out = append(out, info("grade_cap_warning_"+strconv.Itoa(i+1), w))
	}
	return out
}

func uniqSorted(in []string) []string {
	m := map[string]bool{}
	var out []string
	for _, s := range in {
		if !m[s] {
			m[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

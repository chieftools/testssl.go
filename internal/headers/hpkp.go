// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package headers

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/chieftools/testssl.go/upstream"
)

var (
	reHPKPLine     = regexp.MustCompile(`(?i)^Public-Key-Pins`)
	reHPKP         = regexp.MustCompile(`(?i)^Public-Key-Pins:`)
	reHPKPRO       = regexp.MustCompile(`(?i)^Public-Key-Pins-Report-Only:`)
	reHPKPEither   = regexp.MustCompile(`(?i)^Public-Key-Pins:|^Public-Key-Pins-Report-Only:`)
	reNonDigit     = regexp.MustCompile(`[^0-9]`)
	reSPKILine     = regexp.MustCompile(`pin.*=`)
	reHashPrefix   = regexp.MustCompile(`^[a-zA-Z0-9+/\\]*=* *`)
	reIncludeSubWd = regexp.MustCompile(`(?i)\bincludeSubDomains\b`)
)

// runHPKP is run_hpkp. The host certificate is HOSTCERT, the first certificate run_server_defaults found;
// the intermediates come from the HTTP request's handshake, which has the hello of run_hpkp's
// `s_client -showcerts`.
func (st *state) runHPKP() {
	var pins []string
	for _, l := range lines(st.file) {
		if grepWord(l, reHPKPLine) {
			pins = append(pins, l)
		}
	}
	if len(pins) == 0 {
		st.add("HPKP", "INFO", "No support for HTTP Public Key Pinning")
		return
	}
	pinsFile := strings.Join(pins, "\n") + "\n"
	count := func(re *regexp.Regexp) int { return len(grep(pinsFile, re)) }
	first := func(re *regexp.Regexp) string { return strings.Join(grep(pinsFile, re), "\n") }
	var header string
	switch {
	case count(reHPKP) > 1:
		st.add("HPKP_error", "MEDIUM", "multiple Public-Key-Pins in header")
		header = grep(pinsFile, reHPKP)[0]
		st.hpkpCap = true
	case count(reHPKPRO) > 1:
		st.add("HPKP_notice", "INFO", "multiple Public-Key-Pins-Report-Only in header")
		header = grep(pinsFile, reHPKPRO)[0]
	case count(reHPKPEither) == 2:
		header = first(reHPKP)
	case count(reHPKP) == 1:
		header = first(reHPKP)
	default:
		header = first(reHPKPRO)
		st.add("HPKP_SPKIs", "INFO", "Only Public-Key-Pins-Report-Only")
	}
	// sed -e 's/Public-Key-Pins://g' -e 's/Public-Key-Pins-Report-Only://' | tr ';' '\n' | sed -e 's/"//g' -e 's/^ //'
	header = strings.ReplaceAll(header, "Public-Key-Pins:", "")
	header = strings.Replace(header, "Public-Key-Pins-Report-Only:", "", 1)
	var dirs []string
	for _, d := range strings.Split(strings.ReplaceAll(header, ";", "\n"), "\n") {
		dirs = append(dirs, strings.TrimPrefix(strings.ReplaceAll(d, `"`, ""), " "))
	}
	directives := strings.Join(dirs, "\n")

	keys := 0
	for _, d := range dirs {
		if strings.Contains(d, "pin-sha") {
			keys++
		}
	}
	if keys == 1 {
		st.add("HPKP_SPKIs", "HIGH", "Only one key pinned")
		st.hpkpCap = true
	} else {
		st.add("HPKP_SPKIs", "OK", strconv.Itoa(keys)+" keys pinned in header")
	}
	// awk -F= '/max-age/{print $2}' | sed 's/[^[:digit:]]//g', into a `local -i`
	var ages []string
	for _, d := range dirs {
		if strings.Contains(d, "max-age") {
			f := strings.Split(d, "=")
			v := ""
			if len(f) > 1 {
				v = f[1]
			}
			ages = append(ages, reNonDigit.ReplaceAllString(v, ""))
		}
	}
	var age int64
	if len(ages) == 1 {
		age, _ = strconv.ParseInt(ages[0], 10, 64)
	}
	days := age / 86400
	if age >= hpkpMin {
		st.add("HPKP_age", "OK", fmt.Sprintf("HPKP age is set to %d days (%d sec)", days, age))
	} else {
		st.add("HPKP_age", "MEDIUM", fmt.Sprintf("age is set to %d days (%d sec) < %d s = %d days is not good enough.", days, age, hpkpMin, hpkpMin/86400))
		st.hpkpCap = true
	}
	if reIncludeSubWd.MatchString(directives) {
		st.add("HPKP_subdomains", "INFO", "is valid for subdomains as well")
	} else {
		st.add("HPKP_subdomains", "INFO", "is valid for this domain only")
	}
	if rePreload.MatchString(directives) {
		st.add("HPKP_preload", "INFO", "IS marked for browser preloading")
	} else {
		st.add("HPKP_preload", "INFO", "NOT marked for browser preloading")
	}

	// the pins: tr -d ' ' | tr -d '"' | awk -F'=' '/pin.*=/ { print $2 }', so without their base64 padding
	var spkis []string
	for _, d := range dirs {
		d = strings.ReplaceAll(d, " ", "")
		if reSPKILine.MatchString(d) {
			f := strings.Split(d, "=")
			spkis = append(spkis, strings.Fields(f[1])...)
		}
	}
	if len(st.s.Certs) == 0 {
		return // get_host_cert failed
	}
	hostSPKI, hostIssuer := spkiHash(st.s.Certs[0].DER), issuerCN(st.s.Certs[0].DER)
	caIssuer := hostIssuer
	var intermediates []string // "<hash> <name>", intermediate.hashes
	if chain := st.resp.Chain; len(chain) >= 2 {
		for i, der := range chain[1:] {
			if i >= 9 {
				break // level?.crt: level1 to level9
			}
			intermediates = append(intermediates, spkiHash(der)+" "+hpkpName(der))
			caIssuer = issuerCN(der)
		}
	}
	match, backup := false, false
	for _, spki := range spkis {
		if hostSPKI == spki || hostSPKI == spki+"=" {
			match = true
			st.add("HPKP_"+spki, "OK", "SPKI "+spki+" matches the host certificate")
			continue
		}
		var hits []string
		for _, l := range intermediates {
			if strings.Contains(l, spki) {
				hits = append(hits, l)
			}
		}
		if len(hits) > 0 {
			match = true
			st.add("HPKP_"+spki, "OK", `SPKI `+spki+` matches Intermediate CA "`+caNames(hits)+`" pinned in the HPKP header`)
			continue
		}
		hits = rootHashes(spki)
		if len(hits) > 0 {
			match = true
			matchCA := ""
			if len(hits) == 1 {
				matchCA = reHashPrefix.ReplaceAllString(hits[0], "")
			}
			name := caNames(hits)
			if matchCA == caIssuer {
				st.add("HPKP_"+spki, "INFO", `SPKI `+spki+` matches Root CA "`+name+`" pinned. (Root CA part of the chain)`)
			} else {
				backup = true
				st.add("HPKP_"+spki, "INFO", `SPKI `+spki+` matches Root CA "`+name+`" pinned. (Root backup SPKI)`)
			}
			continue
		}
		backup = true
		st.add("HPKP_"+spki, "INFO", "SPKI "+spki+" doesn't match anything. This is ok for a backup for any certificate")
	}
	if !match {
		st.add("HPKP_SPKImatch", "HIGH", "None of the SPKI match your host certificate, intermediate CA or known root CAs. Bricked site?")
		st.hpkpCap = true
	}
	if !backup {
		st.add("HPKP_backup", "HIGH", "No backup keys found. Loss/compromise of the currently pinned key(s) will lead to bricked site.")
		st.hpkpCap = true
	}
}

// caNames is `sed "s/^[a-zA-Z0-9\+\/]*=* *//"` over the matching lines.
func caNames(hits []string) string {
	var out []string
	for _, h := range hits {
		out = append(out, reHashPrefix.ReplaceAllString(h, ""))
	}
	return strings.Join(out, "\n")
}

// rootHashes is `grep -h "$spki" ca_hashes.txt | sort -u`.
func rootHashes(spki string) []string {
	seen := map[string]bool{}
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(upstream.MustRead("ca_hashes.txt")))
	for sc.Scan() {
		if l := sc.Text(); strings.Contains(l, spki) && !seen[l] {
			seen[l] = true
			out = append(out, l)
		}
	}
	sort.Strings(out)
	return out
}

// spkiHash is `openssl x509 -pubkey | grep -v PUBLIC | openssl base64 -d | openssl dgst -sha256 -binary |
// openssl base64`.
func spkiHash(der []byte) string {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return base64.StdEncoding.EncodeToString(sum[:])
}

// onelineName is OpenSSL 3.5's default print of a name: "C=NL, O=Lab, CN=Lab Intermediate".
func onelineName(raw []byte) string {
	var rdns pkix.RDNSequence
	if _, err := asn1.Unmarshal(raw, &rdns); err != nil {
		return ""
	}
	var out []string
	for _, rdn := range rdns {
		var parts []string
		for _, atv := range rdn {
			name, ok := onelineShort[atv.Type.String()]
			if !ok {
				name = atv.Type.String()
			}
			parts = append(parts, name+"="+fmt.Sprint(atv.Value))
		}
		out = append(out, strings.Join(parts, " + "))
	}
	return strings.Join(out, ", ")
}

var onelineShort = map[string]string{
	"2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.10": "O", "2.5.4.11": "OU",
	"2.5.4.5": "serialNumber", "1.2.840.113549.1.9.1": "emailAddress", "0.9.2342.19200300.100.1.25": "DC",
}

// issuerCN is `openssl x509 -issuer -noout | sed 's/^.*CN=//' | sed 's/\/.*$//'`.
func issuerCN(der []byte) string {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return ""
	}
	v := "issuer=" + onelineName(c.RawIssuer)
	if i := strings.LastIndex(v, "CN="); i >= 0 {
		v = v[i+3:]
	}
	v, _, _ = strings.Cut(v, "/")
	return v
}

// hpkpName is get_cn_from_cert (the CNs, each followed by a space), else the subject line.
func hpkpName(der []byte) string {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return ""
	}
	var b strings.Builder
	for _, n := range c.Subject.Names {
		if n.Type.String() == "2.5.4.3" {
			b.WriteString(fmt.Sprint(n.Value) + " ")
		}
	}
	if b.Len() > 0 {
		return b.String()
	}
	return "subject=" + onelineName(c.RawSubject)
}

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
	sections["fs"] = (*page).fs
}

const termWidth = 80 // testssl.sh's terminal width in Cert Chief's runs

const indent30 = "                              "

// alignedMaxWidth is out_row_aligned_max_width: text wrapped at spaces to lines of less than maxWidth
// characters, the lines after the first indented by spaces.
func alignedMaxWidth(text, spaces string, maxWidth int) string {
	maxWidth -= len(spaces)
	var b strings.Builder
	first := true
	for {
		n := len(text)
		var i int
		if n < maxWidth {
			i = n
		} else {
			line := text[:maxWidth]
			if j := strings.LastIndex(line, " "); j >= 0 {
				line = line[:j]
			}
			i = len(line)
			if i == maxWidth {
				// As in bash, i counts the first space too ("${text#* }"), so the line keeps it and the first
				// character of the next one is lost; testssl.sh's pages show that.
				if j := strings.Index(text, " "); j >= 0 {
					i = j + 1
				} else {
					i = n
				}
			}
		}
		if !first {
			b.WriteString("\n" + spaces)
		}
		b.WriteString(text[:i])
		if i == n {
			break
		}
		text = text[i+1:]
		first = false
		if len(text) == 0 {
			break
		}
	}
	return b.String()
}

// byEntry is out_row_aligned_max_width_by_entry: the wrapped text with each entry printed by pr and
// followed by a space.
func (p *page) byEntry(text, spaces string, maxWidth int, pr func(string)) {
	resp := alignedMaxWidth(text, spaces, maxWidth)
	prev := " "
	// read -d " " over the here-string, which ends in a newline; read drops the newlines at an entry's ends
	parts := strings.Split(resp+"\n", " ")
	for k, e := range parts {
		last := k == len(parts)-1
		e = strings.Trim(e, "\n")
		if last && e == "" {
			break
		}
		if e != "" {
			pr(e)
		} else if prev != "" {
			p.ln()
			p.out(" ")
		}
		p.out(" ")
		prev = e
	}
}

var ecdhCurveBits = map[string]int{
	"sect163k1": 163, "sect163r1": 162, "sect163r2": 163, "sect193r1": 193, "sect193r2": 193, "sect233k1": 232,
	"sect233r1": 233, "sect239k1": 238, "sect283k1": 281, "sect283r1": 282, "sect409k1": 407, "sect409r1": 409,
	"sect571k1": 570, "sect571r1": 570, "secp160k1": 161, "secp160r1": 161, "secp160r2": 161, "secp192k1": 192,
	"prime192v1": 192, "secp224k1": 225, "secp224r1": 224, "secp256k1": 256, "prime256v1": 256, "secp384r1": 384,
	"secp521r1": 521, "X25519": 253, "X448": 448, "curveSM2": 256,
}

// pr_ecdh_curve_quality
func (p *page) ecdhCurveQuality(curve string) {
	bits := ecdhCurveBits[curve]
	switch {
	case strings.HasPrefix(curve, "brainpoolP256r1"):
		bits = 256
	case strings.HasPrefix(curve, "brainpoolP384r1"):
		bits = 384
	case strings.HasPrefix(curve, "brainpoolP512r1"):
		bits = 512
	}
	p.ecdhQuality(bits, curve)
}

// pr_sigalg_quality
func (p *page) sigalgQuality(s string) {
	switch {
	case strings.Contains(s, "MD5"):
		p.high(s)
	case strings.Contains(s, "SHA1"):
		p.low(s)
	default:
		p.out(s)
	}
}

var reWeakSigalg = regexp.MustCompile(`[A-Za-z\-]*\+(SHA1|MD5)| `)

// run_fs
func (p *page) fs(sr *report.ScanResult, fs []report.Finding) {
	m := byID(fs)
	p.ln()
	p.headline(" Testing robust forward secrecy (FS)")
	p.underline(" -- omitting Null Authentication/Encryption, 3DES, RC4 ")
	p.ln()
	f := m["FS"]
	switch {
	case f.Finding == "offered":
		p.ln()
		p.good(" FS is offered (OK) ")
		p.out("          ")
		p.out(alignedMaxWidth(m["FS_ciphers"].Finding+" ", indent30, termWidth))
		p.ln()
	case f.Finding == "No ciphers supporting Forward Secrecy offered":
		p.ln()
		p.medium(" No ciphers supporting Forward Secrecy (FS) offered")
		p.ln()
	case f.ID != "":
		p.severity(f.Severity, f.Finding)
		p.ln()
	}
	if f, ok := m["FS_KEMs"]; ok {
		p.bold(" KEMs offered                 ")
		if f.Severity == "MEDIUM" {
			p.medium("None, no PQ safe key exchange")
		} else {
			p.byEntry(f.Finding+" ", indent30, termWidth, p.good)
		}
		p.ln()
	}
	if f, ok := m["FS_ECDHE_curves"]; ok {
		p.bold(" Elliptic curves offered:     ")
		if f.Finding == "" {
			p.medium("None")
		} else {
			p.byEntry(f.Finding+" ", indent30, termWidth, p.ecdhCurveQuality)
		}
		p.ln()
	}
	if f, ok := m["DH_groups"]; ok {
		groups := f.Finding
		if !strings.Contains(groups, "ffdhe") || !strings.Contains(groups, " ") {
			p.bold(" DH group offered:            ")
		} else {
			p.bold(" Finite field group:          ")
		}
		if strings.Contains(groups, "ffdhe") {
			p.good(groups)
		} else {
			// pr_dh: the size of the group is the DH key size of the cipher table
			bits := dhBits(sr)
			if name, b, ok := strings.Cut(groups, " ("); ok && strings.HasSuffix(b, " bits)") {
				groups = name
				bits, _ = strconv.Atoi(strings.TrimSuffix(b, " bits)"))
			}
			p.italic(groups)
			p.out(" (")
			p.dhQuality(bits, strconv.Itoa(bits)+" bits")
			p.out(")")
		}
		p.ln()
	}
	for _, s := range []struct{ id, label string }{
		{"FS_TLS12_sig_algs", " TLS 1.2 sig_algs offered:    "}, {"FS_TLS13_sig_algs", " TLS 1.3 sig_algs offered:    "},
	} {
		f, ok := m[s.id]
		if !ok {
			continue
		}
		p.bold(s.label)
		if reWeakSigalg.ReplaceAllString(f.Finding, "") == "" {
			p.critical(alignedMaxWidth(f.Finding+" ", indent30, termWidth))
		} else {
			p.byEntry(f.Finding+" ", indent30, termWidth, p.sigalgQuality)
		}
		p.ln()
	}
}

// dhBits is the DH key size in the server preferences' cipher table, 0 if none.
func dhBits(sr *report.ScanResult) int {
	for _, f := range sr.Sections["serverPreferences"] {
		if !strings.HasPrefix(f.ID, "cipher-") {
			continue
		}
		fields := strings.Fields(f.Finding)
		for i := 0; i+1 < len(fields); i++ {
			if fields[i] == "DH" || fields[i] == "EDH" {
				if b, err := strconv.Atoi(fields[i+1]); err == nil {
					return b
				}
			}
		}
	}
	return 0
}

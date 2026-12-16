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
	sections["serverPreferences"] = (*page).serverPreferences
}

var prefProtocols = []struct{ ossl, text string }{
	{"ssl2", "SSLv2"}, {"ssl3", "SSLv3"}, {"tls1", "TLSv1"}, {"tls1_1", "TLSv1.1"}, {"tls1_2", "TLSv1.2"}, {"tls1_3", "TLSv1.3"},
}

// run_server_preference with cipher_pref_check and ciphers_by_strength, "wide" as testssl.sh always runs it.
func (p *page) serverPreferences(sr *report.ScanResult, fs []report.Finding) {
	m := byID(fs)
	p.ln()
	p.headline(" Testing server's cipher preferences ")
	p.ln()
	p.ln()
	// neat_header
	p.outln("Hexcode  Cipher Suite Name (OpenSSL)       KeyExch.   Encryption  Bits     Cipher Suite Name (IANA/RFC)")
	p.outln(strings.Repeat("-", 74+51))
	for _, proto := range prefProtocols {
		p.underline(proto.text)
		var rows []report.Finding
		for _, f := range fs {
			if strings.HasPrefix(f.ID, "cipher-"+proto.ossl+"_x") {
				rows = append(rows, f)
			}
		}
		if len(rows) == 0 {
			p.out("\n - \n")
			continue
		}
		switch order, ok := m["cipher_order-"+proto.ossl]; {
		case !ok:
			p.outln(" (listed by strength)")
		case order.Finding == "server":
			p.outln(" (server order)")
		case strings.HasPrefix(order.Finding, "server -- "):
			p.outln(" (server order -- " + strings.TrimPrefix(order.Finding, "server -- ") + ")")
		default:
			p.severity(order.Severity, " (no server order, thus listed by strength)")
			p.ln()
		}
		for _, f := range rows {
			p.cipherRow(proto.text, f.Finding)
			p.ln()
		}
	}
	p.ln()

	p.bold(" Has server cipher order?     ")
	limited := false
	f, ok := m["cipher_order"]
	switch {
	case !ok:
		p.warning("unable to determine")
	case f.Finding == "not a server cipher order for TLS 1.3 configured":
		p.severity(f.Severity, "no (TLS 1.3-only)")
		limited = true
	case f.Finding == "NOT a server cipher order configured":
		if f.Severity == "INFO" {
			p.out("no")
		} else {
			p.severity(f.Severity, "no (NOT ok)")
		}
		limited = true
	case f.Finding == "server -- TLS 1.3 client determined":
		if f.Severity == "OK" {
			p.good("yes (OK)")
			p.out(" -- only for < TLS 1.3")
		} else {
			p.severity(f.Severity, "only for < TLS 1.3")
		}
	case f.Finding == "server -- < TLS 1.3 client determined":
		if f.Severity == "INFO" {
			p.out("only for TLS 1.3")
		} else {
			p.severity(f.Severity, "no (NOT ok)")
			p.out(" -- only for TLS 1.3")
		}
	case f.Finding == "server (TLS 1.3)":
		p.out("yes (TLS 1.3-only)")
	case f.Finding == "server":
		p.best("yes (OK)")
		if strings.HasPrefix(m["cipher_order-tls1_3"].Finding, "server") {
			p.out(" -- TLS 1.3 and below")
		}
	default:
		p.severity(f.Severity, f.Finding)
	}
	p.ln()
	if limited {
		p.outln(" (limited sense as client will pick)")
	} else {
		p.ln()
	}
}

// cipherRow is neat_list with the cipher's quality highlighted, from the finding "TLSv1.2   xc030   ECDHE-…".
func (p *page) cipherRow(proto, finding string) {
	f := strings.Fields(strings.TrimPrefix(finding, proto))
	if len(f) < 6 {
		p.out(finding)
		return
	}
	hex, ossl := f[0], f[1]
	rfc, strength, enc := f[len(f)-1], f[len(f)-2], f[len(f)-3]
	kx := strings.Join(f[2:len(f)-3], " ")
	p.out(" " + pad(hex, 7) + " " + pad(ossl, 33) + " ")
	what, bits, _ := strings.Cut(kx, " ")
	p.out(what)
	if b, err := strconv.Atoi(bits); err == nil {
		switch what {
		case "DH", "EDH":
			p.dhQuality(b, " "+bits)
		case "ECDH":
			p.ecdhQuality(b, " "+bits)
		default:
			p.out(" " + bits)
		}
	} else if bits != "" {
		p.out(" " + bits)
	}
	if n := 10 - len(kx); n > 0 {
		p.out(strings.Repeat(" ", n))
	}
	p.out(" " + pad(enc, 12) + pad(strength, 8) + " ")
	// SHOW_EACH_C is "false", so ${SHOW_EACH_C:+  %-0s} adds two spaces
	p.out(pad(rfc, 49) + "  ")
}

// pr_dh_quality
func (p *page) dhQuality(bits int, s string) {
	switch {
	case bits <= 600:
		p.critical(s)
	case bits <= 800:
		p.high(s)
	case bits <= 1280:
		p.medium(s)
	case bits >= 2048:
		p.good(s)
	default:
		p.out(s)
	}
}

// pr_ecdh_quality
func (p *page) ecdhQuality(bits int, s string) {
	switch {
	case bits <= 80:
		p.critical(s)
	case bits <= 108:
		p.high(s)
	case bits <= 163:
		p.medium(s)
	case bits <= 193:
		p.low(s)
	case bits <= 224:
		p.out(s)
	default:
		p.good(s)
	}
}

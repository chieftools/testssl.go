// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package htmlreport

import (
	"strings"

	"github.com/chieftools/testssl.go/internal/report"
)

func init() {
	sections["protocols"] = (*page).protocols
	sections["ciphers"] = (*page).cipherCategories
}

// byID indexes findings by ID; with several of one ID, the first.
func byID(fs []report.Finding) map[string]report.Finding {
	m := make(map[string]report.Finding, len(fs))
	for _, f := range fs {
		if _, ok := m[f.ID]; !ok {
			m[f.ID] = f
		}
	}
	return m
}

// run_protocols, sub_quic, run_npn and run_alpn.
func (p *page) protocols(sr *report.ScanResult, fs []report.Finding) {
	m := byID(fs)
	p.ln()
	p.headline(" Testing protocols ")
	p.underline("via sockets except NPN+ALPN ")
	p.ln()
	p.ln()
	for _, row := range []struct{ id, label string }{
		{"SSLv2", " SSLv2      "}, {"SSLv3", " SSLv3      "}, {"TLS1", " TLS 1      "}, {"TLS1_1", " TLS 1.1    "},
		{"TLS1_2", " TLS 1.2    "}, {"TLS1_3", " TLS 1.3    "},
	} {
		f, ok := m[row.id]
		if !ok {
			continue
		}
		p.bold(row.label)
		p.protocol(row.id, f)
		p.ln()
	}
	if f, ok := m["QUIC"]; ok {
		p.bold(" QUIC       ")
		switch {
		case f.Finding == "not offered":
			p.out("not offered or timed out")
		case f.Severity == "OK" && strings.HasPrefix(f.Finding, "offered"):
			// the protocol and ALPN are on the screen only
			p.best("offered (OK)")
			p.out(": QUICv1 (h3)")
			if strings.Contains(f.Finding, "as advertised in DNS HTTPS RR") {
				p.out(", as advertised in DNS HTTPS RR")
			}
		case f.Finding == "not offered (but UDP connection succeeded) but contradicts HTTPS DNS RR entry":
			p.out("not offered (but UDP connection succeeded), ")
			p.low("double check wrt HTTPS DNS RR entry")
		default:
			p.severity(f.Severity, f.Finding)
		}
		p.ln()
	}
	if f, ok := m["NPN"]; ok {
		p.bold(" NPN/SPDY   ")
		switch {
		case f.Finding == "not possible for TLS 1.3-only hosts":
			p.warning("There's no such thing as NPN on TLS 1.3-only hosts")
		case strings.HasPrefix(f.Finding, "offered with "):
			p.out(strings.TrimPrefix(f.Finding, "offered with "))
		default:
			p.severity(f.Severity, f.Finding)
		}
		p.ln()
	}
	if f, ok := m["ALPN"]; ok || m["ALPN_HTTP2"].ID != "" {
		p.bold(" ALPN/HTTP2 ")
		if f.Finding == "not offered" {
			p.outln("not offered")
		} else {
			// run_alpn's JSON finding runs the protocols together; the screen separates them, in ALPN_PROTOs
			// order, h2 included
			got := f.Finding
			first := true
			for _, proto := range alpnProtos {
				if proto == "h2" {
					if m["ALPN_HTTP2"].ID == "" {
						continue
					}
				} else if !strings.Contains(got, proto) {
					continue
				} else {
					got = strings.Replace(got, proto, "", 1)
				}
				if !first {
					p.out(", ")
				}
				first = false
				if proto == "h2" {
					p.good(proto)
				} else {
					p.out(proto)
				}
			}
			p.outln(" (offered)")
		}
	}
}

var alpnProtos = strings.Fields("h2 spdy/3.1 http/1.1 grpc-exp h2-fb spdy/1 spdy/2 spdy/3 stun.turn stun.nat-discovery webrtc c-webrtc ftp")

// protocol is the screen text of one protocol's finding.
func (p *page) protocol(id string, f report.Finding) {
	switch f.Finding {
	case "not offered":
		switch {
		case f.Severity == "OK":
			p.best("not offered (OK)")
		case id == "TLS1_3" && f.Severity == "LOW":
			p.low("not offered")
		case f.Severity == "MEDIUM":
			p.medium("not offered")
		default:
			p.out("not offered")
		}
		return
	case "offered":
		switch f.Severity {
		case "OK":
			p.best("offered (OK)")
		case "CRITICAL":
			p.critical("offered (NOT ok)")
		case "HIGH":
			p.high("offered (NOT ok)")
		default:
			p.out("offered")
		}
		return
	case "offered (deprecated)":
		p.low("offered")
		p.out(" (deprecated)")
		return
	case "not offered and downgraded to a weaker protocol":
		p.medium(f.Finding)
		return
	case "not offered + downgraded to weaker protocol":
		p.out("not offered and downgraded to a weaker protocol")
		return
	case "TLSv1.1 is not offered, and downgraded to a weaker protocol":
		p.out("not offered")
		return
	case "not offered, and downgraded to SSL":
		p.medium("not offered")
		return
	case "unexpected results":
		p.warning("Unexpected results")
		p.out(", rerun with DEBUG>=2 or --ssl-native")
		return
	}
	if d, ok := strings.CutPrefix(f.Finding, "offered with "); ok {
		if f.Severity == "OK" {
			p.best("offered (OK)")
		} else {
			p.out("offered (OK)")
		}
		p.out(": " + d)
		return
	}
	if v, ok := strings.CutPrefix(f.Finding, "vulnerable with "); ok && id == "SSLv2" {
		p.critical("offered (NOT ok), also VULNERABLE to DROWN attack")
		p.out(" -- " + strings.TrimSuffix(v, " ciphers") + " ciphers")
		return
	}
	if r, ok := strings.CutPrefix(f.Finding, "connection failed rather than downgrading to "); ok {
		p.out("not offered")
		suffix := ""
		if id == "TLS1" {
			suffix = " (NOT ok)"
		}
		p.critical(" -- connection failed rather than downgrading to " + r + suffix)
		return
	}
	p.severity(f.Severity, f.Finding)
}

var cipherCategories = []struct{ id, label string }{
	{"cipherlist_NULL", " NULL ciphers (no encryption)                    "},
	{"cipherlist_aNULL", " Anonymous NULL Ciphers (no authentication)      "},
	{"cipherlist_EXPORT", " Export ciphers (w/o ADH+NULL)                   "},
	{"cipherlist_LOW", " LOW: 64 Bit + DES, RC[2,4], MD5 (w/o export)    "},
	{"cipherlist_3DES_IDEA", " Triple DES Ciphers / IDEA                       "},
	{"cipherlist_OBSOLETED", " Obsoleted CBC ciphers (AES, ARIA etc.)          "},
	{"cipherlist_STRONG_NOFS", " Strong encryption (AEAD ciphers) with no FS     "},
	{"cipherlist_STRONG_FS", " Forward Secrecy strong encryption (AEAD ciphers)"},
}

// run_cipherlists: sub_cipherlists' screen text follows from the severity.
func (p *page) cipherCategories(sr *report.ScanResult, fs []report.Finding) {
	m := byID(fs)
	p.ln()
	p.headline(" Testing cipher categories ")
	p.ln()
	p.ln()
	for _, c := range cipherCategories {
		f, ok := m[c.id]
		if !ok {
			continue
		}
		p.bold(c.label + "  ")
		switch {
		case f.Severity == "WARN":
			if strings.HasPrefix(f.Finding, "SERVER_ERROR") {
				p.warning(strings.Replace(f.Finding, ", test", ": test", 1))
			} else {
				p.warning(f.Finding)
			}
		case f.Finding == "offered":
			switch f.Severity {
			case "OK":
				if c.id == "cipherlist_STRONG_FS" {
					p.best("offered (OK)")
				} else {
					p.good("offered (OK)")
				}
			case "CRITICAL":
				p.critical("offered (NOT ok)")
			case "HIGH":
				p.high("offered (NOT ok)")
			case "MEDIUM":
				p.medium("offered")
			case "LOW":
				p.low("offered")
			default:
				p.out("offered (OK)")
			}
		case f.Finding == "not offered":
			switch {
			case f.Severity == "OK" && c.id == "cipherlist_LOW":
				p.good("not offered (OK)")
			case f.Severity == "OK":
				p.best("not offered (OK)")
			case f.Severity == "MEDIUM":
				p.medium("not offered")
			default:
				p.out("not offered")
			}
		default:
			p.severity(f.Severity, f.Finding)
		}
		p.ln()
	}
	p.ln()
}

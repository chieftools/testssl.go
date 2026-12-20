// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

// Package protocols derives the protocols section of testssl.sh's report (run_protocols, run_npn, run_alpn)
// and its pretest (pre_128cipher) from the model.
package protocols

import (
	"fmt"
	"regexp"
	"strings"

	"go.chief.tools/testssl.go/internal/model"
	"go.chief.tools/testssl.go/internal/report"
)

// ALPNProtocols is ALPN_PROTOs: run_alpn offers each alone, in this order.
var ALPNProtocols = []string{"h2", "spdy/3.1", "http/1.1", "grpc-exp", "h2-fb", "spdy/1", "spdy/2", "spdy/3", "stun.turn",
	"stun.nat-discovery", "webrtc", "c-webrtc", "ftp"}

// TLS13Drafts are the drafts run_protocols looks for, as their supported_versions numbers, newest first.
var TLS13Drafts = []uint16{0x7f1c, 0x7f1b, 0x7f1a, 0x7f19, 0x7f18, 0x7f17, 0x7f16, 0x7f15, 0x7f14, 0x7f13, 0x7f12}

func f(id, severity, text string) report.Finding {
	return report.Finding{ID: id, Severity: severity, Finding: text}
}

// Pretest is the pre_128cipher finding of the pretest section.
func Pretest(s *model.Server) []report.Finding {
	if s.SizeLimitBug {
		return []report.Finding{f("pre_128cipher", "MEDIUM", "128 cipher limit bug")}
	}
	return []report.Finding{f("pre_128cipher", "INFO", "No 128 cipher limit bug")}
}

// versionString is detected_version_string: "SSLv3" or "TLSv1.<minor-1>".
func versionString(v uint16) string {
	if v == 0x0300 {
		return "SSLv3"
	}
	return fmt.Sprintf("TLSv1.%d", int(v)-0x0301)
}

// dotted is ${DETECTED_TLS_VERSION:0:2}.${DETECTED_TLS_VERSION:2:2}.
func dotted(v uint16) string { return fmt.Sprintf("%02X.%02X", v>>8, v&0xff) }

// is03 is [[ $DETECTED_TLS_VERSION == 03* ]].
func is03(v uint16) bool { return v>>8 == 0x03 }

// tls13Only is TLS13_ONLY.
func tls13Only(s *model.Server) bool {
	return s.Offers(model.TLS13) && !s.Offers(model.TLS12) && !s.Offers(model.TLS11) && !s.Offers(model.TLS10) &&
		!s.Offers(model.SSLv3)
}

var npnKnown = regexp.MustCompile(`h2|spdy|http`)

// Findings is the protocols section: one finding per protocol, QUIC for HTTP, NPN and ALPN.
func Findings(s *model.Server) []report.Finding {
	var out []report.Finding
	add := func(id, severity, text string) { out = append(out, f(id, severity, text)) }
	var latest uint16 // latest_supported
	latestString := func() string { return versionString(latest) }
	down := func(p model.Protocol) uint16 { return s.DowngradedTo[p] }

	// SSLv2: sslv2_sockets; a server hello says how many ciphers it has
	if s.Offers(model.SSLv2) {
		if n := len(s.CiphersFor(model.SSLv2)); n == 0 {
			out = append(out, report.Finding{ID: "SSLv2", Severity: "HIGH", Finding: "offered, no cipher",
				CVE: "CVE-2015-3197", CWE: "CWE-310"})
		} else {
			add("SSLv2", "CRITICAL", fmt.Sprintf("vulnerable with %d ciphers", n))
		}
	} else {
		add("SSLv2", "OK", "not offered")
	}

	// SSLv3
	switch v := down(model.SSLv3); {
	case s.Offers(model.SSLv3):
		add("SSLv3", "HIGH", "offered")
		latest = 0x0300
	case v == 0:
		add("SSLv3", "OK", "not offered")
	case is03(v):
		add("SSLv3", "CRITICAL", "server responded with higher version number ("+versionString(v)+") than requested by client")
	default:
		add("SSLv3", "CRITICAL", "server responded with version number "+dotted(v))
	}

	// TLS 1.0
	switch v := down(model.TLS10); {
	case s.Offers(model.TLS10):
		add("TLS1", "LOW", "offered (deprecated)")
		latest = 0x0301
	case v == 0 && latest == 0:
		add("TLS1", "INFO", "not offered")
	case v == 0:
		add("TLS1", "CRITICAL", "connection failed rather than downgrading to "+latestString())
	case v == 0x0300:
		add("TLS1", "MEDIUM", "not offered, and downgraded to SSL")
	case is03(v):
		add("TLS1", "CRITICAL", "server responded with higher version number ("+versionString(v)+") than requested by client")
	default:
		add("TLS1", "CRITICAL", "server responded with version number "+dotted(v))
	}

	// TLS 1.1
	switch v := down(model.TLS11); {
	case s.Offers(model.TLS11):
		add("TLS1_1", "LOW", "offered (deprecated)")
		latest = 0x0302
	case v == 0 && latest == 0:
		add("TLS1_1", "INFO", "not offered")
	case v == 0:
		add("TLS1_1", "CRITICAL", "connection failed rather than downgrading to "+latestString())
	case v == latest:
		add("TLS1_1", "CRITICAL", "TLSv1.1 is not offered, and downgraded to a weaker protocol")
	case v == 0x0300 && latest == 0x0301:
		add("TLS1_1", "CRITICAL", "not offered, and downgraded to SSLv3 rather than TLSv1.0")
	case is03(v) && v > 0x0302:
		add("TLS1_1", "CRITICAL", "not offered, server responded with higher version number ("+versionString(v)+") than requested by client")
	default:
		add("TLS1_1", "CRITICAL", "server responded with version number "+dotted(v))
	}

	// TLS 1.2, judged after the TLS 1.3 pretest
	offersTLS13 := s.Offers(model.TLS13)
	switch v := down(model.TLS12); {
	case s.Offers(model.TLS12):
		add("TLS1_2", "OK", "offered")
		latest = 0x0303
	case v == 0 && latest == 0 && offersTLS13:
		add("TLS1_2", "INFO", "not offered")
	case v == 0 && latest == 0:
		add("TLS1_2", "MEDIUM", "not offered")
	case v == 0:
		add("TLS1_2", "CRITICAL", "connection failed rather than downgrading to "+latestString())
	case v == latest:
		add("TLS1_2", "MEDIUM", "not offered and downgraded to a weaker protocol")
	case is03(v) && v < latest:
		add("TLS1_2", "CRITICAL", "not offered, and downgraded to "+versionString(v)+" rather than "+latestString())
	case is03(v) && v > 0x0303:
		add("TLS1_2", "CRITICAL", "not offered, server responded with higher version number ("+versionString(v)+") than requested by client")
	default:
		add("TLS1_2", "CRITICAL", "server responded with version number "+dotted(v))
	}

	// TLS 1.3
	switch v := down(model.TLS13); {
	case offersTLS13:
		add(tls13Offered(s.TLS13Versions))
		latest = 0x0304
	case v == 0 && latest == 0:
		add("TLS1_3", "LOW", "not offered")
	case v == 0:
		add("TLS1_3", "CRITICAL", "connection failed rather than downgrading to "+latestString())
	case v == latest:
		add("TLS1_3", "INFO", "not offered + downgraded to weaker protocol")
	case is03(v) && v < latest:
		add("TLS1_3", "CRITICAL", "not offered, and downgraded to "+versionString(v)+" rather than "+latestString())
	case is03(v) && v > 0x0304:
		add("TLS1_3", "CRITICAL", "not offered, server responded with higher version number ("+versionString(v)+") than requested by client")
	default:
		add("TLS1_3", "CRITICAL", "server responded with version number "+dotted(v))
	}

	// sub_quic, for HTTP only. Its "has_https_rr_h3" tests are always true where written as [[ "$x" ]], and
	// the RR is never looked up without DNS (--nodns, IP address scans).
	if s.Service == "HTTP" {
		switch s.QUIC {
		case model.QUICOffered:
			add("QUIC", "OK", "offered")
		case model.QUICTimeout:
			add("QUIC", "INFO", "not offered")
		case model.QUICFailed:
			add("QUIC", "LOW", "not offered (but UDP connection succeeded) but contradicts HTTPS DNS RR entry")
		}
	}
	if s.StartTLS {
		return out
	}

	// run_npn
	switch {
	case tls13Only(s):
		add("NPN", "WARN", "not possible for TLS 1.3-only hosts")
	case strings.TrimSpace(s.NPN) == "":
		add("NPN", "INFO", "not offered")
	case npnKnown.MatchString(s.NPN):
		add("NPN", "INFO", "offered with "+s.NPN+" (advertised)")
	default:
		add("NPN", "INFO", "please check manually, server response was ambiguous ...")
	}

	// run_alpn: h2 gets its own finding, the others are joined by ", "
	var others []string
	for _, p := range s.ALPN {
		if p == "h2" {
			add("ALPN_HTTP2", "OK", p)
		} else {
			others = append(others, p)
		}
	}
	switch {
	case len(others) > 0:
		add("ALPN", "INFO", strings.Join(others, ", "))
	case len(s.ALPN) == 0:
		add("ALPN", "INFO", "not offered")
	}
	return out
}

// tls13Offered is the TLS1_3 finding of a server that offers TLS 1.3: the drafts and final it accepted.
func tls13Offered(versions []uint16) (string, string, string) {
	has := func(v uint16) bool {
		for _, x := range versions {
			if x == v {
				return true
			}
		}
		return false
	}
	var names []string
	for _, d := range TLS13Drafts {
		if has(d) {
			names = append(names, fmt.Sprintf("draft %d", d&0xff))
		}
	}
	switch {
	case has(0x0304):
		return "TLS1_3", "OK", "offered with " + strings.Join(append(names, "final"), ", ")
	case len(names) > 0:
		return "TLS1_3", "INFO", "offered with " + strings.Join(names, ", ")
	}
	return "TLS1_3", "WARN", "unexpected results"
}

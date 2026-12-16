// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package serverdefaults

import (
	"fmt"
	"strings"

	"github.com/chieftools/testssl.go/internal/model"
	"github.com/chieftools/testssl.go/internal/report"
)

// Options are testssl.sh's settings that change the section.
type Options struct {
	// DaysWarn1 and DaysWarn2 are DAYS2WARN1 and DAYS2WARN2: certificates expiring within so many days get
	// MEDIUM and HIGH. They are halved for Let's Encrypt certificates.
	DaysWarn1, DaysWarn2 int
	// DaysValidShortLived is DAYS_VALID_SHORTLIVED: certificates valid for at most so many days are short-lived.
	DaysValidShortLived int
}

// DefaultOptions are testssl.sh's defaults.
func DefaultOptions() Options {
	return Options{DaysWarn1: 60, DaysWarn2: 30, DaysValidShortLived: 10}
}

// Findings returns the "serverDefaults" section in testssl.sh's order.
func Findings(s *model.Server, opt Options) []report.Finding {
	var out []report.Finding
	add := func(id, sev, text string) { out = append(out, finding(id, sev, text)) }
	tls13Only := s.Offers(model.TLS13) && !s.Offers(model.TLS12) && !s.Offers(model.TLS11) &&
		!s.Offers(model.TLS10) && !s.Offers(model.SSLv3)

	if len(s.Extensions) == 0 {
		add("TLS_extensions", "INFO", "(none)")
	} else {
		add("TLS_extensions", "INFO", "'"+strings.Join(s.Extensions, "' '")+"'")
	}
	switch {
	case hasExtensionNumber(s, 23):
		if tls13Only {
			add("TLS_misses_extension_23", "LOW", "Misconfiguration: Extended main secret extension detected for TLS 1.3-only")
		} else {
			add("TLS_misses_extension_23", "INFO", "Extended main secret extension detected")
		}
	case !tls13Only:
		add("TLS_misses_extension_23", "MEDIUM", "No extended main secret extension, violates RFC 7627/9325 & may cause connection problems")
	}

	switch {
	case !s.SessionTicket:
		add("TLS_session_ticket", "INFO", "no -- no lifetime advertised")
	case s.TicketLifetime > 24*3600:
		add("TLS_session_ticket", "LOW", fmt.Sprintf("valid for %d seconds (>daily)", s.TicketLifetime))
	default:
		add("TLS_session_ticket", "INFO", fmt.Sprintf("valid for %d seconds only (<daily)", s.TicketLifetime))
	}
	if s.SessionIDs {
		add("SSL_sessionID_support", "INFO", "yes")
	} else {
		add("SSL_sessionID_support", "INFO", "no")
	}
	probe := func(id string) {
		if v, ok := s.Probes[id]; ok {
			add(id, v.Severity, v.Finding)
		}
	}
	probe("sessionresumption_ticket")
	if s.SessionIDs {
		probe("sessionresumption_ID")
		probe("early_data")
	} else {
		add("sessionresumption_ID", "INFO", "No Session ID, no resumption")
		add("early_data", "OK", "No early data: no session SSL ID")
	}
	probe("TLS_timestamp")
	if s.Offers(model.TLS13) {
		add("certificate_compression", "INFO", s.CertCompression)
	} else {
		// the ID of this branch is the one set before the test, not certificate_compression
		add("cert_compression", "INFO", "N/A")
	}
	add("clientAuth", "INFO", s.ClientAuth)
	if s.ClientAuth == "optional" || s.ClientAuth == "required" {
		if len(s.ClientAuthCAs) <= 1 {
			add("clientAuth_CA_list", "INFO", strings.Join(s.ClientAuthCAs, ""))
		} else {
			for i, ca := range s.ClientAuthCAs {
				add(fmt.Sprintf("clientAuth_CA_list #%d", i+1), "INFO", ca)
			}
		}
	}

	if len(s.Certs) == 0 {
		if tls13Only {
			add("scanProblem", "WARN", "Client problem: We need openssl supporting TLS 1.3. We can't continue with 'server defaults' as we cannot retrieve the certificate.")
		} else {
			add("scanProblem", "WARN", "Client problem: No server certificate could be retrieved. Thus we can't continue with 'server defaults'.")
		}
	}
	add("cert_numbers", "INFO", fmt.Sprint(len(s.Certs)))
	for i := range s.Certs {
		out = append(out, certInfo(s, &s.Certs[i], i+1, len(s.Certs), opt, &CertRating{})...)
	}
	return out
}

func hasExtensionNumber(s *model.Server, n int) bool {
	suffix := fmt.Sprintf("/#%d", n)
	for _, e := range s.Extensions {
		if strings.HasSuffix(e, suffix) {
			return true
		}
	}
	return false
}

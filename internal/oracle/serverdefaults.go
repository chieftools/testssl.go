// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package oracle

import (
	"crypto/x509"
	"encoding/base64"
	"regexp"
	"strconv"
	"strings"
	"time"

	"go.chief.tools/testssl.go/internal/model"
	"go.chief.tools/testssl.go/internal/report"
	"go.chief.tools/testssl.go/internal/serverdefaults"
)

var ticketLifetime = regexp.MustCompile(`^valid for (\d+) seconds`)

// readServerDefaults reads the facts behind run_server_defaults that aren't per certificate.
func readServerDefaults(s *model.Server, sr *report.ScanResult) {
	// The report doesn't keep the URI; the host stands in for it, which only the DNS CAA check looks at.
	s.Hostname, s.URI = sr.TargetHost, sr.TargetHost
	if sec, err := strconv.ParseInt(sr.StartTime, 10, 64); err == nil {
		s.ScanTime = time.Unix(sec, 0).UTC()
	}
	get := func(id string) (report.Finding, bool) { return sr.Get("serverDefaults", id) }
	if f, ok := get("TLS_session_ticket"); ok {
		if m := ticketLifetime.FindStringSubmatch(f.Finding); m != nil {
			s.SessionTicket = true
			s.TicketLifetime, _ = strconv.Atoi(m[1])
		}
	}
	if f, ok := get("SSL_sessionID_support"); ok {
		s.SessionIDs = f.Finding == "yes"
	}
	if s.Probes == nil {
		s.Probes = map[string]model.Verdict{}
	}
	for _, id := range []string{"sessionresumption_ticket", "sessionresumption_ID", "early_data", "TLS_timestamp"} {
		if f, ok := get(id); ok {
			s.Probes[id] = model.Verdict{Severity: f.Severity, Finding: f.Finding}
		}
	}
	if f, ok := get("certificate_compression"); ok && f.Finding != "N/A" {
		s.CertCompression = f.Finding
	}
	if f, ok := get("clientAuth"); ok {
		s.ClientAuth = f.Finding
	}
	for _, f := range sr.Sections["serverDefaults"] {
		if f.ID == "clientAuth_CA_list" || strings.HasPrefix(f.ID, "clientAuth_CA_list #") {
			s.ClientAuthCAs = append(s.ClientAuthCAs, f.Finding)
		}
	}
	s.NoSNICert = noSNICert(s, sr)
}

// noSNICert reconstructs what testssl.sh saw of the certificate sent without SNI. The report only has its
// CN (cert_commonName_wo_SNI) and what cert_trust and cert_trust_wildcard say about it, so its names are made
// up to fit: the names of the certificate it was compared with when the result was the same without SNI,
// just the CN when SNI is mandatory, else those of a certificate in the report with that CN. A wildcard name
// that doesn't match is added when the certificate with SNI can't have caused cert_trust_wildcard.
func noSNICert(s *model.Server, sr *report.ScanResult) *model.Identity {
	for i, c := range s.Certs {
		if c.NoSNI {
			continue
		}
		suffix := ""
		if len(s.Certs) > 1 {
			suffix = " <hostCert#" + strconv.Itoa(i+1) + ">"
		}
		get := func(id string) string {
			f, _ := sr.Get("serverDefaults", id+suffix)
			return f.Finding
		}
		cn := get("cert_commonName_wo_SNI")
		if cn == "" || strings.HasPrefix(cn, "request w/o SNI didn't succeed") {
			return nil
		}
		own := identityOf(c.DER)
		trust := get("cert_trust")
		id := &model.Identity{CNs: []string{cn}, DNSNames: []string{cn}}
		switch {
		case strings.HasSuffix(trust, "(same w/o SNI)") && own != nil:
			id.DNSNames, id.IPs = own.DNSNames, own.IPs
		case strings.HasSuffix(trust, "(SNI mandatory)"):
		default:
			for _, other := range s.Certs {
				if o := identityOf(other.DER); o != nil && strings.EqualFold(strings.Join(o.CNs, " "), cn) {
					id = o
					break
				}
			}
		}
		if get("cert_trust_wildcard") != "" && own != nil && !serverdefaults.WildcardTrust(s.Hostname, own) &&
			!serverdefaults.WildcardTrust(s.Hostname, id) {
			id.DNSNames = append(id.DNSNames, "*.invalid")
		}
		return id
	}
	return nil
}

// identityOf reads the names compare_server_name_to_cert uses (only DNS and IP SANs are needed here).
func identityOf(der []byte) *model.Identity {
	x, err := x509.ParseCertificate(der)
	if err != nil {
		return nil
	}
	id := &model.Identity{DNSNames: x.DNSNames}
	for _, atv := range x.Subject.Names {
		if atv.Type.String() == "2.5.4.3" {
			if v, ok := atv.Value.(string); ok {
				id.CNs = append(id.CNs, v)
			}
		}
	}
	for _, ip := range x.IPAddresses {
		id.IPs = append(id.IPs, ip.String())
	}
	return id
}

// derFromOneLine decodes pem_to_one_line's format.
func derFromOneLine(s string) []byte {
	s = strings.TrimPrefix(s, "-----BEGIN CERTIFICATE-----")
	s = strings.TrimSuffix(s, "-----END CERTIFICATE-----")
	s = strings.NewReplacer(`\\n`, "", `\n`, "", "\n", "", " ", "").Replace(s)
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil
	}
	return b
}

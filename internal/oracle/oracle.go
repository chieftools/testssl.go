// Package oracle rebuilds a model.Server from the findings of a testssl.sh report.
//
// This is test tooling: it lets the code that turns a model into findings (rating, derived vulnerabilities,
// client simulation predictions) be checked offline against thousands of real testssl.sh reports, without
// connecting to a single server. Where a fact can be derived from other facts (like RC4 on TLS 1.1 from the
// cipher list), the oracle deliberately leaves it out so the derivation gets tested too.
package oracle

import (
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/chieftools/testssl.go/internal/ciphers"
	"github.com/chieftools/testssl.go/internal/clientsim"
	"github.com/chieftools/testssl.go/internal/model"
	"github.com/chieftools/testssl.go/internal/report"

	"github.com/chieftools/testssl.go/internal/ossl"
)

var (
	cipherID   = regexp.MustCompile(`^cipher-(ssl2|ssl3|tls1|tls1_1|tls1_2|tls1_3)_x([0-9a-f]+)$`)
	certSuffix = regexp.MustCompile(`^(.*?)(?: <hostCert#(\d+)>)?$`)
)

var protoIDs = map[string]model.Protocol{
	"SSLv2": model.SSLv2, "SSLv3": model.SSLv3, "TLS1": model.TLS10,
	"TLS1_1": model.TLS11, "TLS1_2": model.TLS12, "TLS1_3": model.TLS13,
}

// FromScanResult rebuilds the model of a server from its scan result.
func FromScanResult(sr *report.ScanResult) *model.Server {
	s := &model.Server{Protocols: map[model.Protocol]model.Offer{}, Service: sr.Service,
		OpenSSL: ossl.ByVersion(sr.OpenSSL)}
	s.Port, _ = strconv.Atoi(sr.Port)
	if f, ok := sr.Get("pretest", "pre_128cipher"); ok && f.Finding == "128 cipher limit bug" {
		s.SizeLimitBug = true
	}
	if strings.Contains(sr.Service, "ASSUME_HTTP set") {
		// "Couldn't determine service -- ASSUME_HTTP set": testssl.sh carries on with SERVICE=HTTP
		s.Service = "HTTP"
	}

	for id, p := range protoIDs {
		f, ok := sr.Get("protocols", id)
		if !ok {
			continue
		}
		switch {
		case strings.HasPrefix(f.Finding, "offered"), p == model.TLS13 && f.Finding == "unexpected results":
			s.Protocols[p] = model.Offered
		case strings.HasPrefix(f.Finding, "not offered"), strings.HasPrefix(f.Finding, "likely not offered"),
			strings.HasPrefix(f.Finding, "connection failed rather than downgrading"),
			strings.HasPrefix(f.Finding, "TLSv1.1 is not offered"):
			s.Protocols[p] = model.NotOffered
		}
		if p == model.TLS12 && s.Protocols[p] == model.NotOffered {
			if strings.Contains(f.Finding, "downgraded") {
				s.TLS12 = model.TLS12Downgraded
			} else {
				s.TLS12 = model.TLS12NotOffered
			}
		}
	}

	readProtocolAnswers(s, sr)
	readClientSims(s, sr)

	for _, f := range sr.Sections["serverPreferences"] {
		m := cipherID.FindStringSubmatch(f.ID)
		if m == nil {
			continue
		}
		p, _ := model.ProtocolByName(m[1])
		oc := model.OfferedCipher{Protocol: p, Code: m[2]}
		// "TLSv1.2   xc02f   ECDHE-RSA-AES128-GCM-SHA256   ECDH 253   AESGCM ...": the fourth field is the key
		// exchange, followed by its bits for ECDH and DH
		if fields := strings.Fields(f.Finding); len(fields) > 4 {
			oc.KxAlgo = fields[3]
			oc.KxBits, _ = strconv.Atoi(fields[4])
		}
		s.Ciphers = append(s.Ciphers, oc)
	}

	// determine_cert_compression writes an empty certificate_compression finding when its TLS 1.3 handshake
	// fails, and then sets the "TLS 1.3 is not supported" grade warning, even if TLS 1.3 was found before.
	if f, ok := sr.Get("serverDefaults", "certificate_compression"); ok && f.Finding == "" {
		s.TLS13Missing = true
	}

	reorderCiphers(s, sr)
	readGroups(s, sr)

	certs := map[int]*model.Cert{}
	var order []int
	cert := func(n int) *model.Cert {
		if c, ok := certs[n]; ok {
			return c
		}
		certs[n] = &model.Cert{}
		order = append(order, n)
		return certs[n]
	}
	for _, f := range sr.Sections["serverDefaults"] {
		m := certSuffix.FindStringSubmatch(f.ID)
		id, n := m[1], 1
		if m[2] != "" {
			n, _ = strconv.Atoi(m[2])
		}
		switch id {
		case "cert":
			cert(n).DER = derFromOneLine(f.Finding)
		case "cert_trust":
			// a certificate got without SNI has no "(... w/o SNI)" or "(SNI mandatory)" remark
			cert(n).NoSNI = !strings.HasSuffix(f.Finding, ")")
		case "OCSP_stapling":
			switch {
			case f.Finding == "offered":
				cert(n).Staple = "successful"
			case strings.HasPrefix(f.Finding, "stapled OCSP response contained an error response from OCSP responder: "):
				cert(n).Staple = "error: " + strings.TrimPrefix(f.Finding, "stapled OCSP response contained an error response from OCSP responder: ")
			}
		case "cert_ocspRevoked":
			// after OCSP_stapling "offered" it is the verdict on the stapled response, else a --phone-out lookup
			if c := cert(n); c.Staple == "successful" {
				c.StapleRevoked = &model.Verdict{Severity: f.Severity, Finding: f.Finding}
			} else if f.Finding == "revoked" {
				c.Revoked = true
			}
		case "certificate_transparency":
			if src := strings.TrimSuffix(strings.TrimPrefix(f.Finding, "yes ("), ")"); src != f.Finding && src != "certificate extension" {
				cert(n).CTSource = src
			}
		case "cert_crlRevoked":
			if f.Finding == "revoked" {
				cert(n).Revoked = true
			}
		default:
			if strings.HasPrefix(id, "intermediate_cert <#") {
				c := cert(n)
				c.Intermediates = append(c.Intermediates, derFromOneLine(f.Finding))
			}
		}
	}
	for _, n := range order {
		s.Certs = append(s.Certs, *certs[n])
	}
	if f, ok := sr.Get("serverDefaults", "clientAuth"); ok && f.Finding == "required" {
		s.ClientAuthRequired = true
	}
	readServerDefaults(s, sr)
	if f, ok := sr.Get("serverDefaults", "TLS_extensions"); ok && f.Finding != "(none)" {
		for _, e := range strings.Split(f.Finding, "' '") {
			if e = strings.Trim(e, "' "); e != "" {
				s.Extensions = append(s.Extensions, e)
			}
		}
	}
	if f, ok := sr.Get("headerResponse", "HTTP_status_code"); ok && f.Severity != "WARN" {
		s.HTTPHeaders = true
		if b, ok := sr.Get("headerResponse", "banner_server"); ok && !strings.HasPrefix(b.Finding, "No Server banner") {
			s.HTTPServer = "Server: " + b.Finding
		}
	}
	readDHGroupTLS12(s, sr)

	// Verdicts of the checks that need their own connection. The vulns package only reads them for the
	// servers it decides need the probe, so the decision itself is still tested.
	if s.Probes == nil {
		s.Probes = map[string]model.Verdict{}
	}
	for _, id := range []string{"heartbleed", "CCS", "ticketbleed", "opossum", "ROBOT", "secure_renego",
		"secure_client_renego", "CRIME_TLS", "BREACH", "fallback_SCSV", "winshock"} {
		if f, ok := sr.Get("vulnerabilities", id); ok {
			s.Probes[id] = model.Verdict{Severity: f.Severity, Finding: f.Finding}
		}
	}

	if f, ok := sr.Get("headerResponse", "HSTS_time"); ok {
		switch {
		case strings.HasPrefix(f.Finding, "misconfiguration"):
			s.HSTS = model.HSTSMisconfigured
		case strings.HasPrefix(f.Finding, "0. HSTS is disabled"):
			s.HSTS = model.HSTSDisabled
		case strings.HasPrefix(f.Finding, "max-age too short"):
			s.HSTS = model.HSTSTooShort
		}
	}

	vuln := func(id string) bool {
		f, ok := sr.Get("vulnerabilities", id)
		return ok && strings.HasPrefix(f.Finding, "VULNERABLE")
	}
	s.Heartbleed = vuln("heartbleed")
	s.CCSInjection = vuln("CCS")
	s.Ticketbleed = vuln("ticketbleed")
	s.ROBOT = vuln("ROBOT")
	s.CRIME = vuln("CRIME_TLS")
	s.DROWN = vuln("DROWN")
	s.RC4Offered = vuln("RC4")
	s.InsecureRenego = vuln("secure_renego")
	if f, ok := sr.Get("vulnerabilities", "BEAST"); ok && strings.Contains(f.Finding, "no higher protocols as mitigation") {
		s.BEASTUnmitigated = true
	}
	s.POODLE = vuln("POODLE_SSL")
	if f, ok := sr.Get("vulnerabilities", "fallback_SCSV"); ok && strings.Contains(f.Finding, "vulnerable to POODLE SSL") {
		s.POODLE = true
	}
	return s
}

var orderIDs = map[model.Protocol]string{
	model.SSLv3: "SSLv3", model.TLS10: "TLSv1", model.TLS11: "TLSv1_1", model.TLS12: "TLSv1_2", model.TLS13: "TLSv1_3",
}

// reorderCiphers puts the ciphers in server order (cipherorder_TLSv1_2) and records who picks the cipher.
func reorderCiphers(s *model.Server, sr *report.ScanResult) {
	s.Order = map[model.Protocol]model.CipherOrder{}
	for p, name := range orderIDs {
		if f, ok := sr.Get("serverPreferences", "cipher_order-"+p.Name()); ok {
			switch {
			case strings.Contains(f.Finding, "prioritizes ChaCha"):
				s.Order[p] = model.OrderServerChaCha
			case strings.HasPrefix(f.Finding, "server"):
				s.Order[p] = model.OrderServer
			default:
				s.Order[p] = model.OrderClient
			}
		}
		f, ok := sr.Get("serverPreferences", "cipherorder_"+name)
		if !ok {
			continue
		}
		rank := map[string]int{}
		for i, n := range strings.Fields(f.Finding) {
			if c, ok := ciphers.ByName(n); ok {
				rank[c.Code] = i + 1
			}
		}
		var these []model.OfferedCipher
		var rest []model.OfferedCipher
		for _, c := range s.Ciphers {
			if c.Protocol == p {
				these = append(these, c)
			} else {
				rest = append(rest, c)
			}
		}
		sort.SliceStable(these, func(i, j int) bool {
			ri, rj := rank[these[i].Code], rank[these[j].Code]
			if ri == 0 {
				ri = 1 << 20
			}
			if rj == 0 {
				rj = 1 << 20
			}
			return ri < rj
		})
		s.Ciphers = append(rest, these...)
	}
}

func readGroups(s *model.Server, sr *report.ScanResult) {
	if f, ok := sr.Get("fs", "FS_ECDHE_curves"); ok {
		s.ECDHECurves = strings.Fields(f.Finding)
	}
	if f, ok := sr.Get("fs", "FS_KEMs"); ok && f.Severity == "OK" {
		s.KEMs = strings.Fields(f.Finding)
	}
	if f, ok := sr.Get("fs", "DH_groups"); ok && strings.HasPrefix(f.Finding, "ffdhe") {
		s.FFDHEGroups = strings.Fields(f.Finding)
	}
	if f, ok := sr.Get("fs", "FS_TLS12_sig_algs"); ok {
		s.SigAlgsTLS12 = strings.Fields(f.Finding)
	}
	if f, ok := sr.Get("fs", "FS_TLS13_sig_algs"); ok {
		s.SigAlgsTLS13 = strings.Fields(f.Finding)
	}
	for _, id := range []string{"FS_KEMs", "FS_ECDHE_curves"} {
		if f, ok := sr.Get("fs", id); ok && f.Severity != "MEDIUM" {
			s.Groups = append(s.Groups, strings.Fields(f.Finding)...)
		}
	}
	if f, ok := sr.Get("fs", "DH_groups"); ok {
		s.DHGroup = f.Finding
		if m := regexp.MustCompile(`(\d+) bits|ffdhe(\d+)`).FindStringSubmatch(f.Finding); m != nil {
			s.DHBits, _ = strconv.Atoi(m[1] + m[2])
		}
	}
}

var dhBits = regexp.MustCompile(`\((\d+) bits\)|ffdhe(\d+)`)

// readDHGroupTLS12 takes the TLS 1.2 DHE group from LOGJAM-common_primes, the only place testssl.sh reports
// it, and its size from DH_groups or the key exchange of the DHE ciphers.
func readDHGroupTLS12(s *model.Server, sr *report.ScanResult) {
	f, ok := sr.Get("vulnerabilities", "LOGJAM-common_primes")
	if !ok || strings.HasPrefix(f.Finding, "no DH key") {
		return
	}
	s.DHGroupTLS12 = f.Finding
	if f.Finding == "--" {
		s.DHGroupTLS12 = "Unknown DH group"
	}
	if m := dhBits.FindStringSubmatch(s.DHGroupTLS12); m != nil {
		s.DHGroupTLS12Bits, _ = strconv.Atoi(m[1] + m[2])
		return
	}
	for _, c := range s.Ciphers {
		if c.Protocol <= model.TLS12 && c.KxAlgo == "DH" && c.KxBits > s.DHGroupTLS12Bits {
			s.DHGroupTLS12Bits = c.KxBits
		}
	}
	if s.DHGroupTLS12Bits == 0 {
		if g, ok := sr.Get("fs", "DH_groups"); ok {
			if m := dhBits.FindStringSubmatch(g.Finding); m != nil && m[1] != "" {
				s.DHGroupTLS12Bits, _ = strconv.Atoi(m[1])
			}
		}
	}
}

var (
	higherVersion  = regexp.MustCompile(`higher version number \((SSLv3|TLSv1\.\d)\)`)
	downgradedTo   = regexp.MustCompile(`downgraded to (SSLv3|TLSv1\.\d) rather than`)
	versionNumber  = regexp.MustCompile(`^server responded with version number ([0-9A-Fa-f]{2})\.([0-9A-Fa-f]{2})$`)
	tls13Draft     = regexp.MustCompile(`draft (\d+)`)
	alpnProtocols  = []string{"spdy/3.1", "http/1.1", "grpc-exp", "h2-fb", "spdy/1", "spdy/2", "spdy/3", "stun.turn", "stun.nat-discovery", "webrtc", "c-webrtc", "ftp"}
	protocolOrder  = []model.Protocol{model.SSLv2, model.SSLv3, model.TLS10, model.TLS11, model.TLS12, model.TLS13}
	protocolIDList = []string{"SSLv2", "SSLv3", "TLS1", "TLS1_1", "TLS1_2", "TLS1_3"}
)

func versionOf(name string) uint16 {
	if name == "SSLv3" {
		return 0x0300
	}
	return 0x0301 + uint16(name[len(name)-1]-'0')
}

// readProtocolAnswers reads what the protocols section says beyond offered or not: the version a server
// downgraded to, the TLS 1.3 drafts, the SSLv2 cipher count, QUIC, NPN and ALPN.
func readProtocolAnswers(s *model.Server, sr *report.ScanResult) {
	s.DowngradedTo = map[model.Protocol]uint16{}
	var latest uint16
	for i, id := range protocolIDList {
		p := protocolOrder[i]
		f, ok := sr.Get("protocols", id)
		if !ok {
			continue
		}
		if s.Offers(p) {
			if p != model.SSLv2 {
				latest = [...]uint16{0, 0x0300, 0x0301, 0x0302, 0x0303, 0x0304}[p]
			}
			continue
		}
		t := f.Finding
		var v uint16
		switch {
		case p == model.SSLv2:
			if m := regexp.MustCompile(`^vulnerable with (\d+) ciphers$`).FindStringSubmatch(t); m != nil {
				s.Protocols[p] = model.Offered
			}
			if t == "offered, no cipher" {
				s.Protocols[p] = model.Offered
			}
			continue
		case t == "not offered, and downgraded to SSL", strings.HasSuffix(t, "downgraded to SSLv3 rather than TLSv1.0"):
			v = 0x0300
		case strings.Contains(t, "downgraded to a weaker protocol"), strings.Contains(t, "downgraded to weaker protocol"):
			v = latest
		case higherVersion.MatchString(t):
			v = versionOf(higherVersion.FindStringSubmatch(t)[1])
		case downgradedTo.MatchString(t):
			v = versionOf(downgradedTo.FindStringSubmatch(t)[1])
		case versionNumber.MatchString(t):
			m := versionNumber.FindStringSubmatch(t)
			hi, _ := strconv.ParseUint(m[1], 16, 8)
			lo, _ := strconv.ParseUint(m[2], 16, 8)
			v = uint16(hi)<<8 | uint16(lo)
		}
		if v != 0 {
			s.DowngradedTo[p] = v
		}
	}
	if f, ok := sr.Get("protocols", "TLS1_3"); ok && strings.HasPrefix(f.Finding, "offered with ") {
		for _, m := range tls13Draft.FindAllStringSubmatch(f.Finding, -1) {
			n, _ := strconv.Atoi(m[1])
			s.TLS13Versions = append(s.TLS13Versions, 0x7f00|uint16(n))
		}
		if strings.HasSuffix(f.Finding, "final") {
			s.TLS13Versions = append(s.TLS13Versions, 0x0304)
		}
	}
	if f, ok := sr.Get("protocols", "QUIC"); ok {
		switch {
		case strings.HasPrefix(f.Finding, "offered"):
			s.QUIC = model.QUICOffered
		case strings.Contains(f.Finding, "UDP connection succeeded"):
			s.QUIC = model.QUICFailed
		case f.Finding == "not offered":
			s.QUIC = model.QUICTimeout
		}
	}
	if f, ok := sr.Get("protocols", "NPN"); ok {
		switch {
		case strings.HasPrefix(f.Finding, "offered with "):
			s.NPN = strings.TrimSuffix(strings.TrimPrefix(f.Finding, "offered with "), " (advertised)")
		case strings.HasPrefix(f.Finding, "please check manually"):
			s.NPN = "?"
		}
	}
	if _, ok := sr.Get("protocols", "ALPN_HTTP2"); ok {
		s.ALPN = append(s.ALPN, "h2")
	}
	if f, ok := sr.Get("protocols", "ALPN"); ok && f.Finding != "not offered" {
		rest := f.Finding
		for _, p := range alpnProtocols {
			if strings.HasPrefix(rest, p) {
				s.ALPN = append(s.ALPN, p)
				rest = rest[len(p):]
			}
		}
	}
}

// readClientSims reads the browserSimulations section back into the answers of the simulated clients. Clients
// whose finding doesn't parse (older 3.3dev commits didn't show the key exchange) are left out.
func readClientSims(s *model.Server, sr *report.ScanResult) {
	for _, f := range sr.Sections["browserSimulations"] {
		short, ok := strings.CutPrefix(f.ID, "clientsimulation-")
		if !ok {
			continue
		}
		a, ok := clientsim.ParseFinding(f.Finding)
		if !ok {
			continue
		}
		if s.ClientSims == nil {
			s.ClientSims = map[string]model.ClientAnswer{}
		}
		s.ClientSims[short] = a
	}
}

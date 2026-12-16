// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package probe

import (
	"bytes"
	"context"
	"encoding/asn1"
	"strings"

	"github.com/chieftools/testssl.go/internal/ciphers"
	"github.com/chieftools/testssl.go/internal/model"
	"github.com/chieftools/testssl.go/internal/serverdefaults"
)

// run_server_defaults fetches the server's certificates with one handshake per kind of key: up to seven
// for TLS 1.2 and lower (get_server_certificate with a cipher list per authentication, narrowed down after
// each find), six for TLS 1.3 (by signature algorithm), the TLS 1.1 handshakes without SNI, and one
// handshake without SNI for the certificate a client without SNI gets. Certs reproduces those handshakes.

// tls13CertType is one of the TLS 1.3 certificate types of run_server_defaults. testssl.sh asks s_client
// for it if its OpenSSL knows the signature algorithms (OSSL_SUPPORTED_SIGALGS of the image), with its own
// hello otherwise.
type tls13CertType struct {
	spec string
	// openssl are the algorithms of `-sigalgs` as s_client sends them with -tls1_3 at the default security
	// level (no SHA-1, no SHA-224), nil if testssl.sh's OpenSSL doesn't know them.
	openssl []uint16
	// socket are the algorithms of testssl.sh's own signature_algorithms extension for the type.
	socket []uint16
}

// noSNICiphers is run_server_defaults's list for its own TLS 1.3 hello without SNI: OpenSSL 1.1.1's, with
// all five TLS 1.3 suites.
var noSNICiphers = []uint16{0xc02c, 0xc030, 0x009f, 0xcca9, 0xcca8, 0xccaa, 0xc02b, 0xc02f,
	0x009e, 0xc024, 0xc028, 0x006b, 0xc023, 0xc027, 0x0067, 0xc00a,
	0xc014, 0x0039, 0xc009, 0xc013, 0x0033, 0x009d, 0x009c, 0x1302,
	0x1303, 0x1301, 0x1304, 0x1305, 0x003d, 0x003c, 0x0035, 0x002f,
	0x00ff}

var tls13CertTypes = []tls13CertType{
	{"tls1_3_RSA", []uint16{0x0804, 0x0805, 0x0806, 0x0809, 0x080a, 0x080b, 0x0401, 0x0501, 0x0601},
		[]uint16{0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0201, 0x0809, 0x080a, 0x080b}},
	{"tls1_3_ECDSA", []uint16{0x0403, 0x0503, 0x0603, 0x081a, 0x081b, 0x081c},
		[]uint16{0x0403, 0x0503, 0x0603, 0x0203, 0x081a, 0x081b, 0x081c}},
	{"tls1_3_EdDSA", []uint16{0x0807, 0x0808}, []uint16{0x0807, 0x0808}},
	{"tls1_3_MLDSA", []uint16{0x0904, 0x0905, 0x0906}, []uint16{0x0904, 0x0905, 0x0906}},
	{"tls1_3_SM2", nil, []uint16{0x0708}},
	{"tls1_3_SLHDSA", nil, []uint16{0x0911, 0x0912, 0x0913, 0x0914, 0x0915, 0x0916, 0x0917, 0x0918, 0x0919,
		0x091a, 0x091b, 0x091c}},
}

// the TLS 1.3 suites of certificate_transparency's hello
var ctTLS13Ciphers = []uint16{0x00c6, 0x00c7, 0x1301, 0x1302, 0x1303, 0x1304, 0x1305, 0xc0b4, 0xc0b5}

var (
	// the DER of the OIDs certificate_transparency looks for: SCTs in a certificate and in an OCSP response
	oidCertSCTDER = []byte{0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x02}
	oidOCSPSCTDER = []byte{0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x05}
)

// certCiphers is get_server_certificate's cipher list for a ciphers_to_test value like "aRSA:eRSA"; it
// tests each name with =~, so as a substring.
func certCiphers(spec string) []uint16 {
	var out []uint16
	for _, l := range []struct {
		name string
		list []string
	}{{"aRSA", certARSA}, {"eRSA", certERSA}, {"aDSS", certADSS}, {"aDH", certADH}, {"aECDH", certAECDH},
		{"aECDSA", certAECDSA}, {"aGOST", certAGOST}} {
		if strings.Contains(spec, l.name) {
			for _, c := range l.list {
				out = append(out, hexCode(c))
			}
		}
	}
	return out
}

// certAuth is how run_server_defaults classifies the suite a TLS 1.2 handshake got: the authentication it
// then tests alone, which the next test leaves out.
func certAuth(code uint16) string {
	c, ok := ciphers.ByCode(ciphers.CodeOf([]byte{byte(code >> 8), byte(code)}))
	if !ok {
		return ""
	}
	rfc := c.RFC
	has := func(p ...string) bool {
		for _, x := range p {
			if strings.HasPrefix(rfc, x) {
				return true
			}
		}
		return false
	}
	switch {
	case has("TLS_DHE_RSA_", "TLS_ECDHE_RSA_", "TLS_CECPQ1_RSA_"):
		return "aRSA"
	case has("TLS_RSA_", "SSL_") || strings.HasPrefix(rfc, "TLS_GOST") && strings.Contains(rfc, "_RSA_"):
		return "eRSA"
	case has("TLS_DHE_DSS_"):
		return "aDSS"
	case has("TLS_DH_"):
		return "aDH"
	case has("TLS_ECDH_"):
		return "aECDH"
	case has("TLS_ECDHE_ECDSA_", "TLS_CECPQ1_ECDSA_"):
		return "aECDSA"
	case has("TLS_GOST"):
		return "aGOST"
	}
	return ""
}

// without is ${spec/name/} with run_server_defaults' clean-up of the colons.
func without(spec, name string) string {
	s := strings.Replace(spec, name, "", 1)
	s = strings.Replace(s, "::", ":", 1)
	return strings.TrimPrefix(s, ":")
}

// a certificate found, with what the handshake that found it showed
type certFound struct {
	leaf    []byte
	chain   [][]byte
	staple  []byte
	version uint16
	spec    string
	noSNI   bool
	ct      string
}

// statusRequest is the status_request extension of testssl.sh's hellos (00,05,00,05,01,00,00,00,00).
var statusRequest = []byte{1, 0, 0, 0, 0}

// certTLS12 is get_server_certificate for TLS 1.2 and lower with sockets: the protocols in turn (skipping
// those known not to be offered), with the status_request and signed_certificate_timestamp extensions; if
// none answers, once more with the last protocol without status_request. nil without a certificate.
func (sc *Scan) certTLS12(ctx context.Context, s *model.Server, spec string, protos []model.Protocol, sni string) (*Reply, error) {
	list := certCiphers(spec)
	if len(list) == 0 {
		return nil, nil
	}
	list = append(list, SCSVRenegotiation)
	send := func(p model.Protocol, extra []byte) (*Reply, error) {
		r, err := sc.send(ctx, Hello{Version: versionByte[p], Ciphers: list, Mode: "all", Extra: extra, SNI: sni})
		if err != nil || !r.OK() || len(r.Certs) == 0 {
			return nil, err
		}
		return r, nil
	}
	sct := extension(0x0012, nil)
	var last model.Protocol
	for _, p := range protos {
		last = p
		if s.Protocols[p] == model.NotOffered {
			continue
		}
		if r, err := send(p, append(append([]byte{}, sct...), extension(0x0005, statusRequest)...)); r != nil || err != nil {
			return r, err
		}
	}
	// testssl.sh's last try uses the last protocol of the loop even if it skipped it; a protocol known to be
	// off can't answer, so that try is left out
	if s.Protocols[last] == model.NotOffered {
		return nil, nil
	}
	return send(last, sct)
}

// certTLS13 is get_server_certificate for a TLS 1.3 type. wait: finish the handshake and wait for a session
// ticket, as s_client under hold_stdin does. testssl.sh collects the TLS extensions s_client prints even
// when it got no certificate, those of its own hello only with one.
func (sc *Scan) certTLS13(ctx context.Context, t tls13CertType, wait bool) (*Reply, error) {
	var h ClientHello
	b := sc.ossl()
	viaOpenSSL := t.openssl != nil && b.TLS13 && b.Sigalgs
	if viaOpenSSL {
		h = OpenSSLHello{Version: VersionTLS13, Ciphers: osslTLS13Only, SigAlgs: t.openssl, Status: true,
			SNI: sc.Target.SNI, Decrypt: true, Complete: wait}
	} else {
		extra := append(extension(0x0012, nil), extension(0x0005, statusRequest)...)
		extra = append(extra, extension(0x000d, list16(t.socket))...)
		h = Hello{Version: VersionTLS13, Ciphers: tls13CipherList, Mode: "all+", Extra: extra, SNI: sc.Target.SNI}
	}
	r, err := sc.send(ctx, h)
	if err != nil {
		return nil, err
	}
	ok := r.Decrypted && len(r.Certs) > 0
	switch {
	case viaOpenSSL:
		sc.seen.exts.addOpenSSL(r)
	case ok:
		sc.seen.exts.addSocket(r)
	}
	if !ok {
		return nil, nil
	}
	return r, nil
}

// Certs measures the certificates (model.Server.Certs), the certificate sent without SNI and, when a TLS 1.3
// handshake gets one, the session ticket lifetime. It needs the protocols (Ciphers).
func (sc *Scan) Certs(ctx context.Context, s *model.Server) error {
	sc.mark(s)
	if s.Offers(model.SSLv2) && !s.Offers(model.SSLv3) && !s.Offers(model.TLS10) && !s.Offers(model.TLS11) &&
		!s.Offers(model.TLS12) && !s.Offers(model.TLS13) {
		return nil // an SSLv2-only server: testssl.sh reads its certificate from the SSLv2 hello
	}
	sni := sc.Target.SNI
	host := s.Hostname
	if host == "" {
		host = sni
	}
	var found []*certFound
	sawSCT := false
	record := func(r *Reply, spec string, noSNI bool) bool {
		sawSCT = sawSCT || r.SCT()
		for _, f := range found {
			if bytes.Equal(f.leaf, r.Certs[0]) {
				return false
			}
		}
		found = append(found, &certFound{leaf: r.Certs[0], chain: r.Certs[1:], staple: r.Staple,
			version: r.Version, spec: spec, noSNI: noSNI})
		return true
	}

	all := []model.Protocol{model.TLS12, model.TLS11, model.TLS10, model.SSLv3}
	specs := [9]string{1: "aRSA:eRSA", 3: "aDSS:aDH:aECDH:aECDSA:aGOST"}
	if s.SizeLimitBug {
		// run_server_defaults splits the list, which would be too long for such a server
		specs[3], specs[6] = "aDSS:aDH:aECDH", "aECDSA:aGOST"
	}
	var got12 [8]bool
	for n := 1; n <= 7; n++ {
		if specs[n] == "" {
			continue
		}
		r, err := sc.certTLS12(ctx, s, specs[n], all, sni)
		if err != nil {
			return err
		}
		if r == nil {
			continue
		}
		got12[n] = true
		sc.seen.exts.addSocket(r)
		sc.noteSessionProto(r.Version)
		if auth := certAuth(r.Cipher); auth != "" {
			if specs[n+1] == "" && n < 7 {
				specs[n+1] = without(specs[n], auth)
			}
			specs[n] = auth
		}
		record(r, specs[n], false)
	}

	ticket, wait := 0, true
	if s.Protocols[model.TLS13] != model.NotOffered {
		for _, t := range tls13CertTypes {
			r, err := sc.certTLS13(ctx, t, wait && t.openssl != nil)
			if err != nil {
				return err
			}
			if r == nil {
				continue
			}
			sc.noteSessionProto(r.Version)
			if t.openssl != nil && wait {
				// only the first lifetime counts; a server that sent no ticket in time won't for the next
				ticket, wait = r.TicketLifetime, false
				if ticket > 0 {
					sc.seen.ticketReply, sc.seen.ticketLifetime = r, ticket
				}
			}
			record(r, t.spec, false)
		}
	}

	// the TLS 1.1 handshakes without SNI, for each TLS 1.2 type found
	var noSNI []byte
	if s.Protocols[model.TLS11] != model.NotOffered {
		for n := 1; n <= 7; n++ {
			if !got12[n] {
				continue
			}
			r, err := sc.certTLS12(ctx, s, specs[n], []model.Protocol{model.TLS11}, "")
			if err != nil {
				return err
			}
			if r == nil {
				continue
			}
			if noSNI == nil {
				noSNI = r.Certs[0]
			}
			sc.noteSessionProto(r.Version)
			if len(found) > 0 && !noSNIRelated(host, r.Certs[0], found[0].leaf) {
				continue
			}
			record(r, specs[n], true)
		}
	}
	// the certificate a client without SNI gets: plain s_client, so all suites and protocols. An s_client
	// without TLS 1.3 has testssl.sh's own hello do it for a server with TLS 1.3, with OpenSSL 1.1.1's
	// suites, and s_client only if that handshake gave no certificate (a group it can't derive a key with).
	if sni != "" && len(found) > 0 && noSNI == nil {
		plain := true
		if !sc.ossl().TLS13 && s.Protocols[model.TLS13] == model.Offered {
			r, err := sc.send(ctx, Hello{Version: VersionTLS13, Ciphers: noSNICiphers, Mode: "all+"})
			if err != nil {
				return err
			}
			switch {
			case !r.OK():
				plain = false
			case len(r.Certs) > 0 && (r.Version < 0x0304 || r.Decrypted):
				noSNI, plain = r.Certs[0], false
			}
		}
		if plain {
			h := sc.plainHello()
			h.SNI, h.Decrypt = "", true
			r, err := sc.send(ctx, h)
			if err != nil {
				return err
			}
			if r.OK() && len(r.Certs) > 0 && (r.Version < 0x0304 || r.Decrypted) {
				noSNI = r.Certs[0]
			}
		}
	}

	// certificate_transparency: SCTs in the certificate or the stapled response need no handshake; with one
	// certificate the TLS extensions seen so far tell, with more one handshake per certificate does
	for _, f := range found {
		if bytes.Contains(f.leaf, oidCertSCTDER) || bytes.Contains(f.staple, oidOCSPSCTDER) {
			continue
		}
		if len(found) == 1 {
			if sawSCT {
				f.ct = "TLS extension"
			}
			continue
		}
		r, err := sc.ctHello(ctx, f)
		if err != nil {
			return err
		}
		if r != nil && r.OK() && r.SCT() {
			f.ct = "TLS extension"
			sc.seen.exts.addSocket(r)
		}
	}

	s.Certs = nil
	for _, f := range found {
		c := model.Cert{DER: f.leaf, Intermediates: f.chain, NoSNI: f.noSNI, CTSource: f.ct}
		if len(f.staple) > 0 {
			c.Staple, c.StapleDER = stapleStatus(f.staple), f.staple
		}
		s.Certs = append(s.Certs, c)
	}
	s.NoSNICert = nil
	if noSNI != nil {
		s.NoSNICert = serverdefaults.IdentityOf(noSNI)
	}
	if ticket > 0 {
		s.SessionTicket, s.TicketLifetime = true, ticket
	}
	return nil
}

// noSNIRelated is run_server_defaults' test whether a new certificate from a handshake without SNI belongs to
// the server: it matches the host name, or has the CN of the first certificate and the same or an
// overlapping list of DNS names.
func noSNIRelated(host string, der, first []byte) bool {
	if serverdefaults.NameMatches(host, der) {
		return true
	}
	a, b := serverdefaults.IdentityOf(der), serverdefaults.IdentityOf(first)
	if a == nil || b == nil || !strings.EqualFold(strings.Join(a.CNs, " "), strings.Join(b.CNs, " ")) {
		return false
	}
	if strings.EqualFold(strings.Join(a.DNSNames, " "), strings.Join(b.DNSNames, " ")) {
		return true
	}
	for _, x := range a.DNSNames {
		for _, y := range b.DNSNames {
			if strings.EqualFold(x, y) {
				return true
			}
		}
	}
	return false
}

// ctHello is certificate_transparency's handshake for one of several certificates: its protocol and the
// ciphers (TLS 1.3: signature algorithms) that found it, asking only for SCTs. nil for a type it has no list
// for.
func (sc *Scan) ctHello(ctx context.Context, f *certFound) (*Reply, error) {
	sni := sc.Target.SNI
	if f.noSNI {
		sni = ""
	}
	extra := extension(0x0012, nil)
	if f.version == 0x0304 {
		for _, t := range tls13CertTypes {
			if t.spec == f.spec {
				extra = append(extra, extension(0x000d, list16(t.socket))...)
				return sc.send(ctx, Hello{Version: VersionTLS13, Ciphers: ctTLS13Ciphers, Mode: "all", Extra: extra, SNI: sni})
			}
		}
		return nil, nil
	}
	list := certCiphers(f.spec)
	if len(list) == 0 {
		return nil, nil
	}
	return sc.send(ctx, Hello{Version: byte(f.version & 0xff), Ciphers: append(list, SCSVRenegotiation),
		Mode: "all", Extra: extra, SNI: sni})
}

// stapleStatus is what testssl.sh reads from the status of a stapled OCSP response (`openssl ocsp
// -resp_text`): "successful", or "error: " and the name OpenSSL prints for the responder's status.
func stapleStatus(der []byte) string {
	var resp struct {
		Status asn1.Enumerated
		Rest   asn1.RawValue `asn1:"optional,explicit,tag:0"`
	}
	if _, err := asn1.Unmarshal(der, &resp); err != nil {
		return "" // testssl.sh shows "response status unknown" here, which the model has no way to say
	}
	names := map[asn1.Enumerated]string{0: "successful", 1: "malformedrequest", 2: "internalerror", 3: "trylater",
		5: "sigrequired", 6: "unauthorized"}
	if resp.Status == 0 {
		return "successful"
	}
	return "error: " + names[resp.Status]
}

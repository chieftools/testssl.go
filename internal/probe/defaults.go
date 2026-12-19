// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package probe

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.chief.tools/testssl.go/internal/model"
	"go.chief.tools/testssl.go/internal/serverdefaults"
	"go.chief.tools/testssl.go/upstream"
)

// The rest of run_server_defaults after the certificates: determine_tls_extensions, determine_cert_compression,
// the session ticket of a TLS 1.2 handshake when TLS 1.3 gave none, the session resumption and early data
// tests, the server's clock (tls_time), and client authentication, which testssl.sh notes when it starts
// (determine_optimal_proto). Each reuses what the handshakes before it showed where testssl.sh's own
// handshake could only show the same.

var (
	tlsDataOnce        sync.Once
	tls12Ciphers       []uint16 // TLS12_CIPHER
	tls12Ciphers2nd    []uint16 // TLS12_CIPHER_2ND_TRY
	tls12Ciphers3rd    []uint16 // TLS12_CIPHER_3RD_TRY
	tlsCiphers         []uint16 // TLS_CIPHER, for SSLv3 to TLS 1.1
	tls13Ciphers       []uint16 // TLS13_CIPHER
	alpnProtos         = strings.Fields("h2 spdy/3.1 http/1.1 grpc-exp h2-fb spdy/1 spdy/2 spdy/3 stun.turn stun.nat-discovery webrtc c-webrtc ftp")
	earlyDataGETFormat = "GET / HTTP/1.1\r\nHost: %s\r\nEarly-Data: 1\r\nConnection: close\r\n\r\n"
)

// tlsDataLists reads the TLS12_CIPHER lists and TLS_CIPHER from etc/tls_data.txt.
func tlsDataLists() {
	tlsDataOnce.Do(func() {
		data := string(upstream.MustRead("tls_data.txt"))
		list := func(name string) []uint16 {
			m := regexp.MustCompile(`(?s)` + name + `="([^"]*)"`).FindStringSubmatch(data)
			if m == nil {
				panic("no " + name + " in tls_data.txt")
			}
			var out []uint16
			for _, p := range regexp.MustCompile(`([0-9a-fA-F]{2}),\s*([0-9a-fA-F]{2})`).FindAllStringSubmatch(m[1], -1) {
				hi, _ := strconv.ParseUint(p[1], 16, 8)
				lo, _ := strconv.ParseUint(p[2], 16, 8)
				out = append(out, uint16(hi)<<8|uint16(lo))
			}
			return out
		}
		tls12Ciphers = list("TLS12_CIPHER")
		tls12Ciphers2nd = list("TLS12_CIPHER_2ND_TRY")
		tls12Ciphers3rd = list("TLS12_CIPHER_3RD_TRY")
		tlsCiphers = list("TLS_CIPHER")
		tls13Ciphers = list("TLS13_CIPHER")
	})
}

// alpnExtension is determine_tls_extensions' ALPN extension with ALPN_PROTOs.
func alpnExtension() []byte { return alpnList(alpnProtos) }

// has reports whether TLS_EXTENSIONS has the extension, by name.
func (l extList) has(name string) bool {
	for _, e := range l {
		if n, _, _ := strings.Cut(e, "/#"); n == name {
			return true
		}
	}
	return false
}

// noProtocol is below13's answer for none.
const noProtocol model.Protocol = -1

// below13 is the highest protocol from SSLv3 to TLS 1.2 not known to be off, noProtocol for none.
func below13(s *model.Server) model.Protocol {
	for _, p := range []model.Protocol{model.TLS12, model.TLS11, model.TLS10, model.SSLv3} {
		if s.Protocols[p] != model.NotOffered {
			return p
		}
	}
	return noProtocol
}

func tls13Only(s *model.Server) bool {
	return s.Offers(model.TLS13) && below13(s) == noProtocol
}

// Defaults measures the rest of run_server_defaults (see above). It needs Ciphers and Certs.
func (sc *Scan) Defaults(ctx context.Context, s *model.Server) error {
	sc.mark(s)
	if s.Probes == nil {
		s.Probes = map[string]model.Verdict{}
	}
	if err := sc.determineExtensions(ctx, s); err != nil {
		return err
	}
	if err := sc.certCompression(ctx, s); err != nil {
		return err
	}
	if err := sc.ticketFallback(ctx, s); err != nil {
		return err
	}
	// with one certificate, certificate_transparency goes by the TLS extensions seen
	if len(s.Certs) == 1 && s.Certs[0].CTSource == "" && sc.seen.exts.has("signed certificate timestamps") &&
		!certHasSCT(&s.Certs[0]) {
		s.Certs[0].CTSource = "TLS extension"
	}
	s.SessionTicket, s.TicketLifetime = sc.seen.ticketLifetime > 0, sc.seen.ticketLifetime
	if err := sc.clientAuth(ctx, s); err != nil {
		return err
	}
	s.SessionIDs = sc.seen.sessionID
	if err := sc.resumption(ctx, s); err != nil {
		return err
	}
	if err := sc.earlyData(ctx, s); err != nil {
		return err
	}
	if err := sc.tlsTime(ctx, s); err != nil {
		return err
	}
	s.Extensions = append([]string{}, sc.seen.exts...)
	return nil
}

func certHasSCT(c *model.Cert) bool {
	return bytes.Contains(c.DER, oidCertSCTDER) || bytes.Contains(c.StapleDER, oidOCSPSCTDER)
}

// determineExtensions is determine_tls_extensions: a TLS 1.2 hello with the CBC suites (the server only
// answers encrypt-then-mac with one), unless encrypt-then-mac was seen already, then one with TLS12_CIPHER
// if that got no ServerHello, each asking for the extensions testssl.sh's other hellos leave out.
func (sc *Scan) determineExtensions(ctx context.Context, s *model.Server) error {
	if s.Offers(model.SSLv2) && below13(s) == noProtocol && !s.Offers(model.TLS13) {
		return nil // OPTIMAL_PROTO is -ssl2
	}
	top := below13(s)
	if top == noProtocol {
		return nil // nothing would answer a TLS 1.2 hello
	}
	extra := extension(0x0001, []byte{2})
	extra = append(extra, extension(0x0002, nil)...)
	extra = append(extra, extension(0x0004, nil)...)
	extra = append(extra, extension(0x0012, nil)...)
	extra = append(extra, extension(0x0016, nil)...)
	extra = append(extra, extension(0x0017, nil)...)
	if !s.StartTLS {
		extra = append(extra, alpnExtension()...)
	}
	send := func(list []uint16) (*Reply, error) {
		return sc.send(ctx, Hello{Version: VersionTLS12, Ciphers: list, Mode: "all", Extra: extra, SNI: sc.Target.SNI})
	}
	var r *Reply
	if !sc.seen.exts.has("encrypt-then-mac") && sc.anyCipher(s, top, tlsExtCBC) {
		var err error
		cbc := make([]uint16, 0, len(tlsExtCBC)+1)
		for _, c := range tlsExtCBC {
			cbc = append(cbc, hexCode(c))
		}
		if r, err = send(append(cbc, SCSVRenegotiation)); err != nil {
			return err
		}
	}
	if r == nil || !r.OK() {
		tlsDataLists()
		var err error
		if r, err = send(tls12Ciphers); err != nil {
			return err
		}
	}
	if r.OK() {
		sc.seen.exts.addSocket(r)
		sc.noteSessionProto(r.Version)
	}
	return nil
}

// anyCipher reports whether the server accepts any of the suites with the protocol, or whether that is
// unknown: a hello it can't answer is left out.
func (sc *Scan) anyCipher(s *model.Server, p model.Protocol, list []string) bool {
	if len(s.Ciphers) == 0 {
		return true
	}
	for _, c := range s.Ciphers {
		if c.Protocol != p {
			continue
		}
		for _, l := range list {
			if hexCode(l) == hexCode(c.Code) {
				return true
			}
		}
	}
	return false
}

// certCompressionNames are parse_tls_serverhello's names of RFC 8879's algorithms.
var certCompressionNames = map[uint16]string{1: "ZLIB", 2: "Brotli", 3: "Zstandard"}

// certCompression is determine_cert_compression: TLS 1.3 hellos offering the algorithms not found yet,
// until the server sends its certificate uncompressed. A failed hello is the TLS 1.3 grade warning.
func (sc *Scan) certCompression(ctx context.Context, s *model.Server) error {
	s.CertCompression = ""
	if s.Protocols[model.TLS13] == model.NotOffered {
		return nil
	}
	found := map[uint16]bool{}
	var names []string
	var first *Reply
	for {
		var methods []byte
		for m := uint16(1); m <= 3; m++ {
			if !found[m] {
				methods = append(methods, byte(m>>8), byte(m))
			}
		}
		if len(methods) == 0 {
			break
		}
		extra := extension(0x001b, append([]byte{byte(len(methods))}, methods...))
		r, err := sc.send(ctx, Hello{Version: VersionTLS13, Ciphers: tls13CipherList, Mode: "all+", Extra: extra, SNI: sc.Target.SNI})
		if err != nil {
			return err
		}
		if !r.OK() || r.Version < 0x0304 || !r.Decrypted {
			s.TLS13Missing = true
			return nil
		}
		m := r.CertCompression
		if m == 0 || found[m] || m > 3 {
			break // the last condition keeps testssl.sh's loop from running forever on an algorithm it didn't offer
		}
		if first == nil {
			first = r
		}
		found[m] = true
		name, ok := certCompressionNames[m]
		if !ok {
			name = "unrecognized"
		}
		names = append(names, fmt.Sprintf("%04X/%s", m, name))
	}
	if len(names) == 0 {
		s.CertCompression = "none"
		return nil
	}
	s.CertCompression = strings.Join(names, " ")
	sc.seen.exts.addSocket(first)
	return nil
}

// ticketFallback is run_server_defaults' second chance for a session ticket when no TLS 1.3 handshake got
// one: `s_client -no_tls1_3`, a full handshake of TLS 1.2 or lower, whose ticket arrives before the server's
// Finished. A server that sent no session_ticket extension in a ServerHello sends no ticket, so then only
// the protocol of that handshake matters, which the hellos before showed.
func (sc *Scan) ticketFallback(ctx context.Context, s *model.Server) error {
	if sc.seen.ticketLifetime > 0 || tls13Only(s) || below13(s) == noProtocol {
		return nil
	}
	if !sc.seen.exts.has("session ticket") {
		if p := below13(s); s.Offers(p) {
			sc.noteSessionProto(wireVersion[p])
		}
		return nil
	}
	hs, err := sc.handshake12(ctx, handshake12Opts{rangeHello: true})
	if err != nil {
		return err
	}
	if hs.completed {
		sc.noteSessionProto(hs.version)
		if hs.lifetime > 0 {
			sc.seen.ticketLifetime = int(hs.lifetime)
		}
	}
	return nil
}

// clientAuth is what determine_optimal_proto's first s_client handshake (all protocols) shows: a
// CertificateRequest means "required", or "optional" when s_client still succeeds, which with TLS 1.3 it
// does even when the server rejects the empty certificate (the alert comes after s_client's Finished).
func (sc *Scan) clientAuth(ctx context.Context, s *model.Server) error {
	s.ClientAuth, s.ClientAuthCAs, s.ClientAuthRequired = "none", nil, false
	r := sc.seen.certRequest12
	if s.Offers(model.TLS13) && sc.ossl().TLS13 {
		r = sc.seen.certRequest13 // s_client gets TLS 1.3; 1.0.2's stops at TLS 1.2
	}
	if r == nil {
		return nil
	}
	if r.Version >= 0x0304 {
		s.ClientAuth = "optional"
	} else {
		hs, err := sc.handshake12(ctx, handshake12Opts{rangeHello: true})
		if err != nil {
			return err
		}
		s.ClientAuth = "required"
		if hs.completed {
			s.ClientAuth = "optional"
		}
	}
	s.ClientAuthRequired = s.ClientAuth == "required"
	for _, dn := range r.CertRequestCAs {
		s.ClientAuthCAs = append(s.ClientAuthCAs, serverdefaults.RFC2253(dn))
	}
	if len(s.ClientAuthCAs) == 0 {
		s.ClientAuthCAs = []string{"empty"}
	}
	return nil
}

// verdicts of sub_session_resumption and sub_early_data
var (
	resumeSupported    = model.Verdict{Severity: "INFO", Finding: "supported"}
	resumeNotSupported = model.Verdict{Severity: "INFO", Finding: "not supported"}
	resumeClientAuth   = model.Verdict{Severity: "WARN", Finding: "check couldn't be performed because of client authentication"}
	resumeConnect      = model.Verdict{Severity: "WARN", Finding: "check failed because of connect problem"}
)

// resumption is sub_session_resumption by ticket and by session ID. Both resume with the protocol the ticket
// lifetime came from (sessticket_proto); by ID with -no_ticket, and with TLS 1.2 when the server has no
// tickets but TLS 1.2. testssl.sh makes two connections for each: the first for the session, the second to
// resume it. The ticket test resumes the ticket of get_server_certificate's TLS 1.3 handshake instead.
func (sc *Scan) resumption(ctx context.Context, s *model.Server) error {
	tickets := sc.seen.ticketLifetime > 0
	proto := sc.seen.sessionProto
	if proto > 0x0303 && !sc.ossl().TLS13 {
		proto = 0x0303 // the s_client of sub_session_resumption stops at TLS 1.2
	}
	switch {
	case !tickets:
		s.Probes["sessionresumption_ticket"] = resumeNotSupported
	case s.ClientAuth == "required":
		s.Probes["sessionresumption_ticket"] = resumeClientAuth
	default:
		v, err := sc.resumeByTicket(ctx, proto)
		if err != nil {
			return err
		}
		s.Probes["sessionresumption_ticket"] = v
	}
	if !s.SessionIDs {
		return nil // "No Session ID, no resumption", which serverdefaults writes
	}
	if s.ClientAuth == "required" {
		s.Probes["sessionresumption_ID"] = resumeClientAuth
		return nil
	}
	if !tickets && s.Offers(model.TLS12) {
		proto = 0x0303
	}
	v, err := sc.resumeByID(ctx, proto)
	if err != nil {
		return err
	}
	s.Probes["sessionresumption_ID"] = v
	return nil
}

func (sc *Scan) resumeByTicket(ctx context.Context, proto uint16) (model.Verdict, error) {
	if proto != 0x0304 {
		return sc.resume12(ctx, false)
	}
	var t *Ticket
	if r := sc.seen.ticketReply; r != nil && len(r.Tickets) > 0 {
		t = r.Tickets[len(r.Tickets)-1]
	}
	if t == nil || !hasCode16(osslTLS13Only, t.suite) {
		// a session -tls1_3 can't resume: get one as testssl.sh does
		r, err := sc.send(ctx, OpenSSLHello{Version: VersionTLS13, Ciphers: osslTLS13Only, SNI: sc.Target.SNI, Complete: true})
		if err != nil {
			return model.Verdict{}, err
		}
		if !r.Decrypted {
			return resumeConnect, nil
		}
		if len(r.Tickets) == 0 {
			return resumeConnect, nil // s_client can't read an empty session file
		}
		t = r.Tickets[len(r.Tickets)-1]
	}
	return sc.resume13(ctx, t, false)
}

func (sc *Scan) resumeByID(ctx context.Context, proto uint16) (model.Verdict, error) {
	if proto != 0x0304 {
		return sc.resume12(ctx, true)
	}
	r, err := sc.send(ctx, OpenSSLHello{Version: VersionTLS13, Ciphers: osslTLS13Only, SNI: sc.Target.SNI, NoTicket: true, Complete: true})
	if err != nil {
		return model.Verdict{}, err
	}
	switch {
	case !r.Decrypted:
		return resumeConnect, nil
	case len(r.Tickets) == 0:
		return resumeNotSupported, nil // OpenSSL wrote no session: "not supported"
	}
	return sc.resume13(ctx, r.Tickets[len(r.Tickets)-1], true)
}

// resume13 resumes a TLS 1.3 session and finishes the handshake, for the next ticket. testssl.sh also
// compares the bytes read and written, which only disagrees with "Reused" in odd cases.
func (sc *Scan) resume13(ctx context.Context, t *Ticket, noTicket bool) (model.Verdict, error) {
	r, err := sc.send(ctx, OpenSSLHello{Version: VersionTLS13, Ciphers: osslTLS13Only, SNI: sc.Target.SNI, NoTicket: noTicket,
		PSK: t, Complete: true})
	if err != nil {
		return model.Verdict{}, err
	}
	if !r.OK() {
		return resumeConnect, nil
	}
	if len(r.Tickets) > 0 {
		sc.seen.spare = r.Tickets[len(r.Tickets)-1]
	}
	if _, ok := r.Extension(0x0029); ok {
		return resumeSupported, nil
	}
	return resumeNotSupported, nil
}

// earlyData is sub_early_data: s_client -tls1_3 for a session (sending an HTTP request), then resuming it
// with the request as early data. s_client only sends early data when the ticket allows it, so a ticket
// without the early_data extension needs no second handshake. The session is one of the tickets the
// resumption tests got.
// earlyDataWait bounds how long the early data check reads the answer of a server that sends no session
// ticket before it: OPENSSL2's s_client has no timeout and reads until the server closes.
const earlyDataWait = 60 * time.Second

func (sc *Scan) earlyData(ctx context.Context, s *model.Server) error {
	switch {
	case !s.SessionIDs:
		return nil // "No early data: no session SSL ID", which serverdefaults writes
	case s.ClientAuth == "required":
		s.Probes["early_data"] = resumeClientAuth
		return nil
	case !s.Offers(model.TLS13):
		s.Probes["early_data"] = model.Verdict{Severity: "INFO", Finding: "No TLS 1.3 offered"}
		return nil
	case s.StartTLS:
		s.Probes["early_data"] = model.Verdict{Severity: "OK", Finding: "not tested, as STARTTLS doesn't offer that"}
		return nil
	}
	noEarly := model.Verdict{Severity: "OK", Finding: "No early data"}
	// s_client -tls1_3 of $OPENSSL, or of OPENSSL2 when that has no TLS 1.3; s_client_options adds
	// -ciphersuites with all TLS 1.3 suites only for an $OPENSSL with them, else OPENSSL2 offers its defaults
	// s_client reads the answer until the server closes: $OPENSSL within --openssl-timeout, OPENSSL2 without
	// a limit (earlyDataWait here)
	b, suites, wait := sc.ossl(), osslTLS13Only, sc.D.Timeout
	if !b.TLS13 {
		b, suites, wait = b.TLS13Build(), osslTLS13Default, earlyDataWait
	}
	host := s.Hostname
	if host == "" {
		host = sc.Target.SNI
	}
	request := []byte(fmt.Sprintf(earlyDataGETFormat, host))
	t := sc.seen.spare
	if t == nil {
		// s_client sends the request it reads from stdin and, with -ign_eof, reads until the server closes:
		// some servers (Cloudflare's) send their tickets only with the answer, none after the handshake alone
		r, err := sc.send(ctx, OpenSSLHello{Version: VersionTLS13, Ciphers: suites, SNI: sc.Target.SNI, Complete: true, Build: b,
			Request: request, TicketWait: wait})
		if err != nil {
			return err
		}
		if len(r.Tickets) == 0 {
			s.Probes["early_data"] = model.Verdict{Severity: "WARN", Finding: "check failed (no session data)"}
			return nil
		}
		t = r.Tickets[len(r.Tickets)-1]
	}
	if t.MaxEarlyData == 0 {
		s.Probes["early_data"] = noEarly
		return nil
	}
	r, err := sc.send(ctx, OpenSSLHello{Version: VersionTLS13, Ciphers: suites, SNI: sc.Target.SNI, PSK: t,
		EarlyData: request, Decrypt: true, Build: b})
	if err != nil {
		return err
	}
	for _, e := range r.EncryptedExtensions {
		if e == 0x002a {
			s.Probes["early_data"] = model.Verdict{Severity: "HIGH", Finding: "supported"}
			return nil
		}
	}
	s.Probes["early_data"] = noEarly
	return nil
}

// tlsTime is tls_time: TLS_TIME, the time in the random of the last ServerHello testssl.sh's parser read,
// against TLS_NOW, the local time when tls_time's TLS 1.0 hello got its answer. That hello and the others
// of tls_time only matter when the server answers one (they then set TLS_TIME afresh), or when no hello got
// a ServerHello before; otherwise the result is the earlier random against the time now.
func (sc *Scan) tlsTime(ctx context.Context, s *model.Server) error {
	r := sc.seen.timeReply
	fresh := sc.mayAnswer(s, model.TLS10)
	if r == nil {
		tlsDataLists()
		for _, p := range []model.Protocol{model.TLS10, model.TLS12, model.TLS11, model.SSLv3} {
			if !sc.mayAnswer(s, p) {
				continue
			}
			list := tlsCiphers
			if p == model.TLS12 {
				list = tls12Ciphers
			}
			if _, err := sc.send(ctx, Hello{Version: versionByte[p], Ciphers: list, SNI: sc.Target.SNI}); err != nil {
				return err
			}
			if r = sc.seen.timeReply; r != nil {
				fresh = true
				break
			}
		}
	}
	if r == nil {
		s.Probes["TLS_timestamp"] = model.Verdict{Severity: "INFO", Finding: "None returned by SSLv3 through TLSv1.2"}
		return nil
	}
	now := time.Now()
	if fresh {
		now = r.Time
	}
	diff := strconv.FormatInt(int64(binary.BigEndian.Uint32(r.Random))-now.Unix(), 10)
	switch {
	case len(diff) > 5:
		s.Probes["TLS_timestamp"] = model.Verdict{Severity: "INFO", Finding: "random"}
	default:
		if diff != "0" && !strings.HasPrefix(diff, "-") {
			diff = "+" + diff
		}
		s.Probes["TLS_timestamp"] = model.Verdict{Severity: "INFO", Finding: "off by " + diff + " seconds from your localtime"}
	}
	return nil
}

// mayAnswer: a hello of protocol p can get a ServerHello, from p or a lower protocol not known to be off.
func (sc *Scan) mayAnswer(s *model.Server, p model.Protocol) bool {
	for _, q := range []model.Protocol{model.SSLv3, model.TLS10, model.TLS11, model.TLS12} {
		if s.Protocols[q] != model.NotOffered {
			return true
		}
		if q == p {
			return false
		}
	}
	return false
}

func hasCode16(list []uint16, c uint16) bool {
	for _, x := range list {
		if x == c {
			return true
		}
	}
	return false
}

// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package probe

import (
	"crypto/hmac"
	"encoding/binary"
	"time"

	"go.chief.tools/testssl.go/internal/ossl"
)

// testssl.sh offers the cipher suites its OpenSSL supports with `openssl s_client`, and only the others
// with its own hello (ciphers_by_strength, cipher_pref_check). The two hellos offer different groups, so a
// server can pick a different key exchange for each, and the report shows what the hello that found the
// suite got. OpenSSLHello reproduces the hellos of the OpenSSL builds in the testssl.sh image Cert Chief
// runs (internal/ossl): 1.0.2-bad, and 3.5.9 for servers that only speak TLS 1.3.

// ossl is the OpenSSL testssl.sh runs for this scan.
func (sc *Scan) ossl() *ossl.Build { return sc.OpenSSL.Or() }

// plainHello is `s_client $(s_client_options "-connect ... $SNI")` without a protocol or cipher option:
// with 3.5.9 s_client_options adds all suites (@SECLEVEL=0:ALL:COMPLEMENTOFALL and the TLS 1.3 ones), so
// TLS 1.0 to 1.3; 1.0.2-bad gets no cipher option and offers its default list, up to TLS 1.2.
func (sc *Scan) plainHello() OpenSSLHello {
	if !sc.ossl().TLS13 {
		return OpenSSLHello{Version: VersionTLS12, Min: VersionSSL3, Range: true, SNI: sc.Target.SNI}
	}
	return OpenSSLHello{Version: VersionTLS13, Min: VersionTLS10, Range: true, TLS13: osslAllTLS13, Ciphers: osslAll,
		SNI: sc.Target.SNI}
}

var (
	// signature algorithms of s_client -tls1_2 and -tls1_3
	osslSigAlgsTLS12 = []uint16{0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x0809, 0x080a, 0x080b, 0x0804, 0x0805,
		0x0806, 0x0401, 0x0501, 0x0601, 0x0303, 0x0203, 0x0301, 0x0201, 0x0302, 0x0202, 0x0402, 0x0502, 0x0602}
	osslSigAlgsTLS13 = []uint16{0x0905, 0x0906, 0x0904, 0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x081a, 0x081b,
		0x081c, 0x0809, 0x080a, 0x080b, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601}
	// without a protocol option (-no_tls1_3 included): both lists; at the default security level without SHA1
	osslSigAlgsRange = append(append([]uint16{}, osslSigAlgsTLS13...),
		0x0303, 0x0203, 0x0301, 0x0201, 0x0302, 0x0202, 0x0402, 0x0502, 0x0602)
	osslSigAlgsRangeDefault = append(append([]uint16{}, osslSigAlgsTLS13...),
		0x0303, 0x0301, 0x0302, 0x0402, 0x0502, 0x0602)
	osslGroupsTLS12 = []uint16{0x1d, 0x17, 0x1e, 0x18, 0x19}
	osslGroupsTLS13 = []uint16{0x11ec, 0x1d, 0x17, 0x1e, 0x18, 0x19, 0x100, 0x101}

	// OpenSSLDefaultCiphers are the TLS 1.2 suites s_client offers without -cipher (DEFAULT at the default
	// security level, without PSK and SRP).
	OpenSSLDefaultCiphers = []uint16{0xc02c, 0xc030, 0x009f, 0xcca9, 0xcca8, 0xccaa, 0xc02b, 0xc02f, 0x009e,
		0xc024, 0xc028, 0x006b, 0xc023, 0xc027, 0x0067, 0xc00a, 0xc014, 0x0039, 0xc009, 0xc013, 0x0033, 0x009d,
		0x009c, 0x003d, 0x003c, 0x0035, 0x002f}
	// OpenSSLDefaultTLS13 are the TLS 1.3 suites s_client offers without -ciphersuites.
	OpenSSLDefaultTLS13 = []uint16{0x1302, 0x1303, 0x1301}

	// What s_client offers when testssl.sh passes no cipher option: s_client_options adds
	// -cipher @SECLEVEL=0:ALL:COMPLEMENTOFALL and -ciphersuites with the TLS 1.3 suites of its OpenSSL
	// (TLS13_OSSL_CIPHERS); with -tls1_3 only the latter, so at the default security level, which drops
	// CCM_8 and the integrity-only suites.
	osslAllTLS13 = []uint16{0x1302, 0x1303, 0x1301, 0x1304, 0x1305, 0xc0b4, 0xc0b5}
	osslAll      = []uint16{0xc02c, 0xc030, 0x00a3, 0x009f, 0xcca9, 0xcca8, 0xccaa, 0xc0ad, 0xc09f, 0xc05d,
		0xc061, 0xc057, 0xc053, 0x00a7, 0xc02b, 0xc02f, 0x00a2, 0x009e, 0xc0ac, 0xc09e, 0xc05c, 0xc060, 0xc056,
		0xc052, 0x00a6, 0xc0af, 0xc0ae, 0xc0a3, 0xc0a2, 0xc024, 0xc028, 0x006b, 0x006a, 0xc073, 0xc077, 0x00c4,
		0x00c3, 0x006d, 0x00c5, 0xc023, 0xc027, 0x0067, 0x0040, 0xc072, 0xc076, 0x00be, 0x00bd, 0x006c, 0x00bf,
		0xc00a, 0xc014, 0x0039, 0x0038, 0x0088, 0x0087, 0xc019, 0x003a, 0x0089, 0xc009, 0xc013, 0x0033, 0x0032,
		0x0045, 0x0044, 0xc018, 0x0034, 0x0046, 0x009d, 0xc09d, 0xc051, 0x009c, 0xc09c, 0xc050, 0xc0a1, 0xc0a0,
		0x003d, 0x00c0, 0x003c, 0x00ba, 0x0035, 0x0084, 0x002f, 0x0041, 0xc006, 0xc010, 0xc015, 0x003b, 0x0002,
		0x0001}
	osslTLS13Only = []uint16{0x1302, 0x1303, 0x1301, 0x1304}
	// osslTLS13Default are 3.5.9's default TLS 1.3 suites, without -ciphersuites
	osslTLS13Default = []uint16{0x1302, 0x1303, 0x1301}
)

// tls13OnlyGroup: a group OpenSSL offers only when TLS 1.3 can be negotiated (ffdhe, brainpool for TLS 1.3,
// ML-KEM and the hybrids).
func tls13OnlyGroup(g uint16) bool {
	return g >= 0x1f && g <= 0x21 || g >= 0x100 && g <= 0x104 || g >= 0x200 && g <= 0x202 ||
		g >= 0x11e9 && g <= 0x11ef || g == 0x6399
}

// tls12OnlyGroup: a curve OpenSSL doesn't use with TLS 1.3.
func tls12OnlyGroup(g uint16) bool { return g >= 0x01 && g <= 0x16 || g >= 0x1a && g <= 0x1c }

// OpenSSLHello is the ClientHello of `openssl s_client`, as testssl.sh runs it (-no_comp, -servername; with
// 3.5.9 @SECLEVEL=0 before any cipher list). Either one protocol (-tls1, -tls1_1, -tls1_2, -tls1_3:
// Min 0) or, without such an option, a range of protocols (Range; -no_tls1_3 lowers Version).
type OpenSSLHello struct {
	// Build is the OpenSSL whose s_client sends the hello; Scan.send sets the scan's.
	Build *ossl.Build
	// Version is the highest protocol enabled, VersionTLS10 to VersionTLS13.
	Version byte
	// Min is the lowest protocol of a range; 0 means Version only.
	Min byte
	// Range: no protocol option, so the signature algorithms of both TLS 1.2 and 1.3.
	Range bool
	// DefaultSecLevel: no -cipher, so no @SECLEVEL=0: TLS 1.0 and 1.1 and SHA1 signatures are disabled.
	DefaultSecLevel bool
	// Ciphers in the order given to -cipher (for -tls1_3: to -ciphersuites), without SCSV.
	Ciphers []uint16
	// TLS13 are the suites of -ciphersuites of a range that includes TLS 1.3.
	TLS13 []uint16
	// Groups are the -curves list, nil for OpenSSL's defaults.
	Groups []uint16
	// SigAlgs are the -sigalgs list as OpenSSL sends it (without the algorithms the protocols or the
	// security level rule out), nil for the defaults.
	SigAlgs []uint16
	// Status: -status, an OCSP status_request.
	Status bool
	// ALPN: -alpn, the protocols offered with ALPN.
	ALPN []string
	SNI  string
	// Decrypt: read a TLS 1.3 handshake up to the server's Finished, for the certificates s_client prints.
	Decrypt bool
	// Complete: finish a TLS 1.3 handshake as s_client does and wait for a session ticket as testssl.sh
	// does (hold_stdin, at most 2 s).
	Complete bool
	// NoTicket: -no_ticket, no session_ticket extension.
	NoTicket bool
	// FallbackSCSV: -fallback_scsv, TLS_FALLBACK_SCSV after the other suites.
	FallbackSCSV bool
	// Compress: no -no_comp, so 1.0.2-bad, which has zlib, offers it (run_crime asks for -comp, which
	// s_client_options drops for an OpenSSL without that option, together with -no_comp).
	Compress bool
	// SessionID and TicketData resume a session of TLS 1.2 or lower (-sess_in).
	SessionID, TicketData []byte
	// PSK resumes a TLS 1.3 session (-sess_in); EarlyData is sent as early data with it (-early_data).
	PSK       *Ticket
	EarlyData []byte
	// Request is written once the handshake is done, as s_client does with what it reads from stdin; the
	// answer goes into the reply's App. TLS 1.3 with Complete, TLS 1.2 through handshake12Hello.
	Request []byte
	// TicketWait: with Request, an answer without a session ticket after HEADER_MAXSLEEP is read on until one
	// comes or the server closes, up to TicketWait from the start (`s_client -sess_out -ign_eof` reads until
	// the server closes, and some servers send their tickets only with the answer).
	TicketWait time.Duration
}

func (h OpenSSLHello) request() []byte           { return h.Request }
func (h OpenSSLHello) ticketWait() time.Duration { return h.TicketWait }

// buildHello is an s_client hello, sent by the scan's OpenSSL unless it names one.
type buildHello interface {
	withBuild(b *ossl.Build) ClientHello
}

func (h OpenSSLHello) withBuild(b *ossl.Build) ClientHello {
	if h.Build == nil {
		h.Build = b
	}
	return h
}

func (h OpenSSLHello) offeredPSK() []byte {
	if h.PSK == nil {
		return nil
	}
	return h.PSK.psk
}

// second is s_client's hello after a HelloRetryRequest when it offers a PSK: the new key share, no
// early_data, the cookie before pre_shared_key (which stays last), and the binder over the new transcript
// (prefix: the message_hash of the first hello and the HelloRetryRequest).
func (h OpenSSLHello) second(first []byte, group uint16, cookie, prefix []byte) ([]byte, error) {
	rec, err := secondHello(first, group, nil)
	if err != nil || h.PSK == nil {
		return rec, err
	}
	body := rec[9:]
	p := 2 + 32
	p += 1 + int(body[p])
	p += 2 + int(binary.BigEndian.Uint16(body[p:]))
	p += 1 + int(body[p])
	head, exts := body[:p], body[p+2:]
	var out []byte
	for len(exts) >= 4 {
		t := binary.BigEndian.Uint16(exts)
		n := int(binary.BigEndian.Uint16(exts[2:]))
		switch t {
		case 0x002a:
		case 0x0029:
			out = append(append(out, cookie...), exts[:4+n]...)
		default:
			out = append(out, exts[:4+n]...)
		}
		exts = exts[4+n:]
	}
	nb := append(append(append([]byte{}, head...), u16(len(out))...), out...)
	msg := append([]byte{0x01, 0, byte(len(nb) >> 8), byte(len(nb))}, nb...)
	h.bind(msg, prefix)
	return append([]byte{0x16, 0x03, 0x03, byte(len(msg) >> 8), byte(len(msg))}, msg...), nil
}

// bind fills in the binder at the end of a hello with pre_shared_key: the Finished MAC of the transcript up
// to the hello without the binders (RFC 8446 4.2.11.2); prefix is what precedes the hello.
func (h OpenSSLHello) bind(msg, prefix []byte) {
	t := h.PSK
	s := &schedule{suite: t.suite, h: suiteHash(t.suite)}
	size := s.h().Size()
	binderKey := expandLabel(s.h, earlySecret(s.h, t.psk), "res binder", s.sum(nil), size)
	mac := hmac.New(s.h, expandLabel(s.h, binderKey, "finished", nil, size))
	mac.Write(s.sum(append(append([]byte{}, prefix...), msg[:len(msg)-2-1-size]...)))
	copy(msg[len(msg)-size:], mac.Sum(nil))
}

// early is what s_client sends after the hello when it resumes with early data: a ChangeCipherSpec and the
// data in a record protected with the client_early_traffic_secret. ch is the ClientHello message.
func (h OpenSSLHello) early(ch []byte) []byte {
	if h.PSK == nil || h.EarlyData == nil || h.PSK.MaxEarlyData == 0 {
		return nil
	}
	t := h.PSK
	s := &schedule{suite: t.suite, h: suiteHash(t.suite)}
	secret := expandLabel(s.h, earlySecret(s.h, t.psk), "c e traffic", s.sum(ch), s.h().Size())
	keys, err := s.trafficKeys(secret)
	if err != nil {
		return nil
	}
	return append([]byte{0x14, 0x03, 0x03, 0x00, 0x01, 0x01}, keys.seal(0x17, h.EarlyData)...)
}

func (h OpenSSLHello) decrypts() bool  { return h.Decrypt || h.Complete }
func (h OpenSSLHello) completes() bool { return h.Complete }

// Record returns the hello in a handshake record; nil if s_client would give up before connecting.
func (h OpenSSLHello) Record() []byte {
	if !h.Build.Or().TLS13 {
		return h.record102()
	}
	max, min := h.Version, h.Min
	if min == 0 || min > max {
		min = max
	}
	if h.DefaultSecLevel && min < VersionTLS12 {
		min = VersionTLS12
	}
	var suites []uint16
	if max == VersionTLS13 && min < VersionTLS13 {
		suites = append(suites, h.TLS13...)
	}
	suites = append(suites, h.Ciphers...)
	ecc := max == VersionTLS13
	for _, c := range suites {
		if isECC(c) {
			ecc = true
		}
	}
	// TLS 1.0 enabled: the SCSV; otherwise below TLS 1.3 an empty renegotiation_info
	scsv := min == VersionTLS10
	if scsv {
		suites = append(suites, SCSVRenegotiation)
	}
	if h.FallbackSCSV {
		suites = append(suites, 0x5600)
	}

	// the groups usable with the protocols enabled, and the first that gets a key share
	groups := h.Groups
	shares := []uint16{0x11ec, 0x1d}
	if groups == nil {
		groups = osslGroupsTLS13
		if max < VersionTLS13 {
			groups = osslGroupsTLS12
		}
	} else {
		var usable []uint16
		for _, g := range groups {
			if max < VersionTLS13 && tls13OnlyGroup(g) || min == VersionTLS13 && tls12OnlyGroup(g) {
				continue
			}
			usable = append(usable, g)
		}
		groups = usable
		shares = nil
		for _, g := range groups {
			if !tls12OnlyGroup(g) {
				shares = []uint16{g}
				break
			}
		}
	}

	var exts []byte
	if !scsv && min < VersionTLS13 {
		exts = append(exts, extension(0xff01, []byte{0})...)
	}
	if h.SNI != "" {
		name := []byte(h.SNI)
		exts = append(exts, extension(0x0000, append(append(u16(len(name)+3), 0, byte(len(name)>>8), byte(len(name))), name...))...)
	}
	if ecc && len(groups) > 0 {
		exts = append(exts, extension(0x000b, []byte{0x03, 0x00, 0x01, 0x02})...)
		exts = append(exts, extension(0x000a, list16(groups))...)
	}
	if !h.NoTicket {
		exts = append(exts, extension(0x0023, h.TicketData)...) // session_ticket
	}
	if h.Status {
		exts = append(exts, extension(0x0005, []byte{1, 0, 0, 0, 0})...)
	}
	if h.ALPN != nil {
		exts = append(exts, alpnList(h.ALPN)...)
	}
	exts = append(exts, extension(0x0016, nil)...) // encrypt_then_mac
	exts = append(exts, extension(0x0017, nil)...) // extended_master_secret
	switch {
	case h.SigAlgs != nil:
		exts = append(exts, extension(0x000d, list16(h.SigAlgs))...)
	case h.Range && h.DefaultSecLevel:
		exts = append(exts, extension(0x000d, list16(osslSigAlgsRangeDefault))...)
	case h.Range:
		exts = append(exts, extension(0x000d, list16(osslSigAlgsRange))...)
	case max == VersionTLS13:
		exts = append(exts, extension(0x000d, list16(osslSigAlgsTLS13))...)
	case max == VersionTLS12:
		exts = append(exts, extension(0x000d, list16(osslSigAlgsTLS12))...)
	}
	if max == VersionTLS13 {
		var versions []byte
		for v := max; ; v-- {
			versions = append(versions, 0x03, v)
			if v == min {
				break
			}
		}
		exts = append(exts, extension(0x002b, append([]byte{byte(len(versions))}, versions...))...)
		exts = append(exts, extension(0x002d, []byte{0x01, 0x01})...)
		exts = append(exts, extension(0x0033, keyShares(shares, nil))...)
		if h.PSK != nil && h.EarlyData != nil && h.PSK.MaxEarlyData > 0 {
			exts = append(exts, extension(0x002a, nil)...)
		}
	}
	var binderLen int
	if h.PSK != nil && max == VersionTLS13 {
		// pre_shared_key, last: one identity and its binder, filled in below
		t := h.PSK
		age := uint32(time.Since(t.received).Milliseconds()) + t.AgeAdd
		id := append(append(u16(len(t.Label)), t.Label...), byte(age>>24), byte(age>>16), byte(age>>8), byte(age))
		binderLen = suiteHash(t.suite)().Size()
		body := append(u16(len(id)), id...)
		body = append(append(body, u16(1+binderLen)...), byte(binderLen))
		body = append(body, make([]byte, binderLen)...)
		exts = append(exts, extension(0x0029, body)...)
	}

	legacy := max
	if legacy > VersionTLS12 {
		legacy = VersionTLS12
	}
	body := append([]byte{0x03, legacy}, helloRandom...)
	if max == VersionTLS13 {
		body = append(append(body, byte(len(helloSessionID))), helloSessionID...)
	} else {
		body = append(append(body, byte(len(h.SessionID))), h.SessionID...)
	}
	body = append(body, list16(suites)...)
	body = append(body, 0x01, 0x00)
	body = append(append(body, u16(len(exts))...), exts...)
	msg := append([]byte{0x01, 0, byte(len(body) >> 8), byte(len(body))}, body...)
	if binderLen > 0 {
		h.bind(msg, nil)
	}
	return append([]byte{0x16, 0x03, 0x01, byte(len(msg) >> 8), byte(len(msg))}, msg...)
}

// The curves and signature algorithms of s_client of 1.0.2-bad; the signature algorithms only with TLS 1.2.
var (
	ossl102Groups = []uint16{0x0e, 0x0d, 0x19, 0x1c, 0x0b, 0x0c, 0x1b, 0x18, 0x09, 0x0a, 0x1a, 0x16, 0x17, 0x08,
		0x06, 0x07, 0x14, 0x15, 0x04, 0x05, 0x12, 0x13, 0x01, 0x02, 0x03, 0x0f, 0x10, 0x11}
	ossl102SigAlgs = []uint16{0x0601, 0x0602, 0x0603, 0x0501, 0x0502, 0x0503, 0x0401, 0x0402, 0x0403, 0x0301,
		0x0302, 0x0303, 0x0201, 0x0202, 0x0203}
)

// record102 is the hello of s_client of OpenSSL 1.0.2-bad. It has no TLS 1.3: the version is the highest
// protocol enabled (Version, at most TLS 1.2; a range adds nothing), the SCSV always marks the initial
// handshake, and the extensions are few and fixed (the elliptic curve ones only if the -cipher list has an
// ECC suite, none at all with SSLv3). Of the -cipher list s_client offers what it Offers, in order, without
// duplicates; nil if nothing is left, as s_client then fails before connecting.
func (h OpenSSLHello) record102() []byte {
	b := h.Build.Or()
	max := h.Version
	if max > VersionTLS12 {
		max = VersionTLS12
	}
	listed := h.Ciphers
	if listed == nil {
		listed = b.DefaultCiphers
	}
	var suites []uint16
	ecc := false
	seen := map[uint16]bool{}
	for _, c := range listed {
		ecc = ecc || b.ECC(c)
		if !seen[c] && b.Offers(c, 0x0300|uint16(max)) {
			seen[c] = true
			suites = append(suites, c)
		}
	}
	if len(suites) == 0 {
		return nil
	}
	suites = append(suites, SCSVRenegotiation)
	if h.FallbackSCSV {
		suites = append(suites, 0x5600)
	}

	var exts []byte
	if max >= VersionTLS10 {
		if h.SNI != "" {
			name := []byte(h.SNI)
			exts = append(exts, extension(0x0000, append(append(u16(len(name)+3), 0, byte(len(name)>>8), byte(len(name))), name...))...)
		}
		if ecc {
			groups := h.Groups
			if groups == nil {
				groups = ossl102Groups
			}
			exts = append(exts, extension(0x000b, []byte{0x03, 0x00, 0x01, 0x02})...)
			exts = append(exts, extension(0x000a, list16(groups))...)
		}
		if !h.NoTicket {
			exts = append(exts, extension(0x0023, h.TicketData)...)
		}
		if max == VersionTLS12 {
			exts = append(exts, extension(0x000d, list16(ossl102SigAlgs))...)
		}
		if h.Status {
			exts = append(exts, extension(0x0005, []byte{1, 0, 0, 0, 0})...)
		}
		exts = append(exts, extension(0x000f, []byte{0x01})...) // heartbeat, peer allowed to send
		if h.ALPN != nil {
			exts = append(exts, alpnList(h.ALPN)...)
		}
	}

	body := append([]byte{0x03, max}, helloRandom...)
	body = append(append(body, byte(len(h.SessionID))), h.SessionID...)
	body = append(body, list16(suites)...)
	if h.Compress {
		body = append(body, 0x02, 0x01, 0x00)
	} else {
		body = append(body, 0x01, 0x00)
	}
	if len(exts) > 0 {
		body = append(append(body, u16(len(exts))...), exts...)
	}
	msg := append([]byte{0x01, 0, byte(len(body) >> 8), byte(len(body))}, body...)
	rv := byte(0x01)
	if max == VersionSSL3 {
		rv = 0x00
	}
	return append([]byte{0x16, 0x03, rv, byte(len(msg) >> 8), byte(len(msg))}, msg...)
}

// alpnList is an ALPN extension offering the protocols.
func alpnList(protos []string) []byte {
	var list []byte
	for _, p := range protos {
		list = append(append(list, byte(len(p))), p...)
	}
	return extension(0x0010, append(u16(len(list)), list...))
}

// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package probe

import (
	"strconv"
	"strings"
)

// testssl.sh collects the TLS extensions servers send (TLS_EXTENSIONS) from the output of some handshakes:
// its own parser's lines for its hellos, `s_client -tlsextdebug` for s_client's. The two name some
// extensions differently, and s_client prints the extensions of every message it parses (HelloRetryRequest,
// EncryptedExtensions, CertificateRequest, the certificates, NewSessionTicket), while testssl.sh's parser
// shows those of the ServerHello, EncryptedExtensions and the certificates.

// socketExtNames are parse_tls_serverhello's names.
var socketExtNames = map[uint16]string{
	0x0000: "server name", 0x0001: "max fragment length", 0x0002: "client certificate URL",
	0x0003: "trusted CA keys", 0x0004: "truncated HMAC", 0x0005: "status request", 0x0006: "user mapping",
	0x0007: "client authz", 0x0008: "server authz", 0x0009: "cert type", 0x000a: "supported_groups",
	0x000b: "EC point formats", 0x000c: "SRP", 0x000d: "signature algorithms", 0x000e: "use SRTP",
	0x000f: "heartbeat", 0x0010: "application layer protocol negotiation", 0x0011: "certificate status version 2",
	0x0012: "signed certificate timestamps", 0x0013: "client certificate type", 0x0014: "server certificate type",
	0x0015: "TLS padding", 0x0016: "encrypt-then-mac", 0x0017: "extended main secret", 0x0018: "token binding",
	0x0019: "cached info", 0x0023: "session ticket", 0x0029: "pre-shared key", 0x002a: "early data",
	0x002b: "supported versions", 0x002c: "cookie", 0x002d: "psk key exchange modes",
	0x002e: "ticket early data info", 0x002f: "certificate authorities", 0x0030: "oid filters",
	0x0031: "post handshake auth", 0x0032: "signature algorithms cert", 0x0033: "key share",
	0x0034: "transparency info ", 0x003a: "ticket request ", 0x3374: "next protocol", 0xff01: "renegotiation info",
}

// socketExtName is testssl.sh's name; it calls 40 (key share before TLS 1.3 draft 23) unrecognized.
func socketExtName(id uint16) string {
	if n, ok := socketExtNames[id]; ok {
		return n
	}
	return "unrecognized extension"
}

// opensslExts are the extensions OpenSSL 3.5 parses, by the name `s_client -tlsextdebug` prints ("unknown"
// for those its table lacks). It prints nothing for an extension it doesn't parse.
var opensslExts = map[uint16]string{
	0xff01: "renegotiation info", 0x0000: "server name", 0x0001: "max fragment length", 0x000c: "SRP",
	0x000b: "EC point formats", 0x000a: "supported_groups", 0x0023: "session ticket", 0x0005: "status request",
	0x3374: "next protocol", 0x0010: "application layer protocol negotiation", 0x000e: "use SRTP",
	0x0016: "encrypt-then-mac", 0x0012: "signed certificate timestamps", 0x0017: "extended master secret",
	0x0032: "unknown", 0x0031: "post handshake auth", 0x0013: "client cert type", 0x0014: "server cert type",
	0x000d: "signature algorithms", 0x002b: "supported versions", 0x002d: "psk kex modes", 0x0033: "key share",
	0x002c: "unknown", 0xfde8: "unknown", 0x001b: "compress certificate", 0x002a: "early_data",
	0x002f: "certificate authorities", 0x0015: "TLS padding", 0x0029: "psk",
}

// extList is TLS_EXTENSIONS: "name/#id" entries sorted by number.
type extList []string

// add is one line of extract_new_tls_extensions, with its renames. It skips a name the list already
// contains as a substring (a regex match in testssl.sh, but the names have no special characters) and
// inserts after the entries with the same number.
func (l *extList) add(name string, id uint16) {
	switch {
	case name == "elliptic curves" && id == 10:
		name = "supported_groups"
	case name == "extended master secret" && id == 23:
		name = "extended main secret"
	}
	e := name + "/#" + strconv.Itoa(int(id))
	if strings.Contains(strings.Join(*l, " "), e) {
		return
	}
	i := len(*l)
	for i > 0 && extNumber((*l)[i-1]) > int(id) {
		i--
	}
	*l = append(*l, "")
	copy((*l)[i+1:], (*l)[i:])
	(*l)[i] = e
}

func extNumber(e string) int {
	_, n, _ := strings.Cut(e, "/#")
	v, _ := strconv.Atoi(n)
	return v
}

// addSocket adds what testssl.sh's parser shows of a reply to its own hello: the ServerHello's extensions,
// and for a decrypted TLS 1.3 handshake those of the EncryptedExtensions and the certificates, plus
// compress_certificate for a compressed certificate.
func (l *extList) addSocket(r *Reply) {
	for _, id := range r.Extensions {
		l.add(socketExtName(id), id)
	}
	if r.Version >= 0x0304 && r.Decrypted {
		for _, id := range r.EncryptedExtensions {
			l.add(socketExtName(id), id)
		}
		if r.CertCompression != 0 {
			l.add("compress_certificate", 27)
		}
		for _, id := range r.CertExtensions {
			l.add(socketExtName(id), id)
		}
	}
}

// addOpenSSL adds what `s_client -tlsextdebug` prints for a handshake.
func (l *extList) addOpenSSL(r *Reply) {
	var ids []uint16
	ids = append(ids, r.HRRExtensions...)
	ids = append(ids, r.Extensions...)
	ids = append(ids, r.EncryptedExtensions...)
	ids = append(ids, r.CertRequestExtensions...)
	ids = append(ids, r.CertExtensions...)
	for _, t := range r.Tickets {
		ids = append(ids, t.Extensions...)
	}
	for _, id := range ids {
		if n, ok := opensslExts[id]; ok {
			l.add(n, id)
		}
	}
}

// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

// Package model holds what testssl.go knows about a server.
//
// The probe engine measures each fact once and records it here; every finding of the report, the rating
// included, is computed from this model. That is how testssl.go avoids the repeated connections testssl.sh
// makes when several sections need the same fact.
package model

import (
	"strings"
	"time"

	"go.chief.tools/testssl.go/internal/ossl"
)

// Protocol is an SSL/TLS protocol version.
type Protocol int

const (
	SSLv2 Protocol = iota
	SSLv3
	TLS10
	TLS11
	TLS12
	TLS13
)

// Protocols lists all protocols, oldest first.
var Protocols = []Protocol{SSLv2, SSLv3, TLS10, TLS11, TLS12, TLS13}

// Name returns the protocol as testssl.sh uses it in IDs ("ssl2", "tls1_2").
func (p Protocol) Name() string {
	return [...]string{"ssl2", "ssl3", "tls1", "tls1_1", "tls1_2", "tls1_3"}[p]
}

// ProtocolByName parses the names of Protocol.Name.
func ProtocolByName(name string) (Protocol, bool) {
	for _, p := range Protocols {
		if p.Name() == name {
			return p, true
		}
	}
	return 0, false
}

// Offer is whether a server offers something.
type Offer int

const (
	Unknown Offer = iota
	Offered
	NotOffered
)

// QUICResult is how testssl.sh's QUIC handshake (s_client -quic -alpn h3) went.
type QUICResult int

const (
	QUICUnknown QUICResult = iota
	// QUICOffered: the handshake got the server's certificate.
	QUICOffered
	// QUICTimeout: no handshake within QUIC_WAIT, 3 seconds.
	QUICTimeout
	// QUICFailed: s_client ended without a certificate (an error from the server or the network).
	QUICFailed
)

// CipherOrder says who picks the cipher suite.
type CipherOrder int

const (
	OrderUnknown CipherOrder = iota
	// OrderServer: the server picks its most preferred cipher the client offers.
	OrderServer
	// OrderServerChaCha: like OrderServer, but ChaCha20 wins when the client prefers it.
	OrderServerChaCha
	// OrderClient: the server picks the client's most preferred cipher it supports.
	OrderClient
)

// CiphersFor returns the ciphers offered for a protocol, in server order.
func (s *Server) CiphersFor(p Protocol) []OfferedCipher {
	var out []OfferedCipher
	for _, c := range s.Ciphers {
		if c.Protocol == p {
			out = append(out, c)
		}
	}
	return out
}

// TLS12Absence says how TLS 1.2 is missing, which testssl.sh rates differently.
type TLS12Absence int

const (
	TLS12Present TLS12Absence = iota
	// TLS12NotOffered: no TLS 1.2 handshake possible and no lower protocol either.
	TLS12NotOffered
	// TLS12Downgraded: asking for TLS 1.2 gets a lower protocol.
	TLS12Downgraded
)

// OfferedCipher is a cipher suite the server accepts for a protocol.
type OfferedCipher struct {
	Protocol Protocol
	Code     string // see ciphers.Cipher.Code
	// KxAlgo and KxBits are the key exchange of the handshake that found the suite, as testssl.sh shows it:
	// "ECDH" 253, "DH" 2048, "RSA" 0, "ECDH/MLKEM" 0 (bits only for ECDH and DH).
	KxAlgo string
	KxBits int
}

// Cert is one of the server's certificates (testssl.sh's <hostCert#N>).
//
// Everything testssl.sh says about the certificate itself (key, signature, names, trust, expiry) is derived
// from DER by internal/serverdefaults; only what the handshakes and lookups showed is kept here.
// ClientAnswer is what the server negotiated with a simulated client.
type ClientAnswer struct {
	Connects bool
	Version  uint16 // 0x0303 for TLS 1.2
	Cipher   string // see ciphers.Cipher.Code
	Kx       ClientKx
}

// ClientKx is the key exchange of a simulated client's handshake, as testssl.sh shows it.
type ClientKx struct {
	Kind  string // "ECDH", "DH", "KEM", or "" for none (no forward secrecy)
	Bits  int
	Group string // "X25519", "P-256", "ffdhe2048", "X25519MLKEM768"; "" for DH parameters of no RFC 7919 group
}

type Cert struct {
	// Revoked and RevocationIssue are the results of looking up the CRL and OCSP URIs (testssl.sh does that
	// with --phone-out only): revoked, or the problem the lookup ran into.
	Revoked         bool
	RevocationIssue string

	// DER is the certificate, Intermediates the certificates the server sent after it, in the order sent.
	DER           []byte
	Intermediates [][]byte
	// NoSNI: the server sent this certificate only to a ClientHello without SNI.
	NoSNI bool
	// Staple is the stapled OCSP response: "" when none was sent, "successful", or "error: <status>" when the
	// responder's status wasn't successful ("error: unauthorized"). StapleRevoked is testssl.sh's verdict on
	// a successful response (cert_ocspRevoked).
	Staple        string
	StapleRevoked *Verdict
	// StapleDER is the stapled OCSP response as sent, when the probe measured it; serverdefaults then
	// judges it itself instead of taking StapleRevoked, and finds SCTs in it.
	StapleDER []byte
	// CTSource is where SCTs were found other than in the certificate: "OCSP extension" or "TLS extension",
	// "" for nowhere.
	CTSource string
}

// Identity is what testssl.sh reads from a certificate to match it against the host name.
type Identity struct {
	// CNs are the subject's common names, in order.
	CNs []string
	// DNSNames and IPs are the subject alternative names of type DNS and IP address, in order, written the
	// way OpenSSL prints them.
	DNSNames []string
	IPs      []string
}

// HSTSWarning is the rating warning caused by the HSTS header, empty if none.
type HSTSWarning string

const (
	HSTSOK            HSTSWarning = ""
	HSTSMisconfigured HSTSWarning = "HSTS max-age is misconfigured"
	HSTSDisabled      HSTSWarning = "HSTS is disabled"
	HSTSTooShort      HSTSWarning = "HSTS max-age is too short"
)

// Server is everything known about one server (IP address and port).
type Server struct {
	// OpenSSL is the build testssl.sh ran with (nil: ossl.Default); some findings depend on it.
	OpenSSL *ossl.Build

	StartTLS bool
	// Service is the application protocol testssl.sh detected ("HTTP", "SMTP", ...), "" when unknown.
	Service string
	Port    int
	// ClientAuthRequired: the server requires a client certificate.
	ClientAuthRequired bool
	// SizeLimitBug: the server fails on a ClientHello with more than 128 cipher suites (testssl.sh's
	// SERVER_SIZE_LIMIT_BUG). testssl.sh then leaves some ciphers out of its lists.
	SizeLimitBug bool

	Protocols map[Protocol]Offer
	// DowngradedTo is, for a protocol the server doesn't offer, the version of the ServerHello it answered
	// testssl.sh's hello for that protocol with instead (run_protocols' DETECTED_TLS_VERSION); missing or 0:
	// no ServerHello (an alert, a closed connection).
	DowngradedTo map[Protocol]uint16
	// TLS13Versions are the TLS 1.3 versions the server accepted, as supported_versions has them: 0x0304,
	// drafts 0x7f12 to 0x7f1c.
	TLS13Versions []uint16
	TLS12         TLS12Absence
	// TLS13Missing records that some check found TLS 1.3 not to work (a grade warning in testssl.sh).
	TLS13Missing bool

	// Ciphers the server accepts per protocol, in server preference order where the server has one.
	Ciphers []OfferedCipher
	// Order says who picks the cipher, per protocol.
	Order map[Protocol]CipherOrder

	// Groups are the (EC)DHE groups and KEMs the server supports, OpenSSL names ("X25519", "prime256v1",
	// "X25519MLKEM768"). Their server preference order is not known.
	Groups []string
	// DHGroup is the finite field group of DHE ciphers ("ffdhe2048", "RFC3526/Oakley Group 14", ...), DHBits its size.
	DHGroup string
	DHBits  int

	// DHGroupTLS12 is the finite field group the server uses for DHE key exchange with TLS 1.2 and below,
	// named as testssl.sh names it in LOGJAM-common_primes: "RFC7919/ffdhe2048", "RFC3526/Oakley Group 14",
	// "Unknown DH group", ... Empty when the server offers no DHE cipher below TLS 1.3. DHGroupTLS12Bits is
	// the size of its prime.
	DHGroupTLS12     string
	DHGroupTLS12Bits int
	// ECDHECurves are the ECDHE curves the server supports, OpenSSL names, in testssl.sh's order.
	ECDHECurves []string
	// KEMs are the (hybrid) post-quantum key exchange groups the server supports ("X25519MLKEM768").
	KEMs []string
	// FFDHEGroups are the RFC 7919 groups ("ffdhe2048") the server accepts with TLS 1.3 or with the DHE
	// ciphers of TLS 1.2.
	FFDHEGroups []string
	// SigAlgsTLS12 and SigAlgsTLS13 are the signature algorithms the server signs its key exchange with,
	// testssl.sh's names ("RSA-PSS-RSAE+SHA256", "ECDSA+SHA256"), in the order testssl.sh finds them:
	// it offers all untested ones in reverse table order and records the server's pick each time.
	SigAlgsTLS12 []string
	SigAlgsTLS13 []string

	// Extensions are the TLS extensions the server sent in any handshake, named as testssl.sh does
	// ("session ticket/#35"), sorted by number.
	Extensions []string

	// Hostname is the name certificates are matched against (testssl.sh's NODE), URI the target as given on
	// the command line (URI; the DNS CAA check looks at it), ScanTime when the certificates were checked
	// (for expiry).
	Hostname string
	URI      string
	ScanTime time.Time

	// SessionTicket: the server issued a session ticket, with a lifetime hint of TicketLifetime seconds.
	SessionTicket  bool
	TicketLifetime int
	// SessionIDs: the server issues session IDs (testssl.sh's NO_SSL_SESSIONID is false).
	SessionIDs bool
	// CertCompression are the TLS 1.3 certificate compression methods as testssl.sh writes them
	// ("0002/Brotli", "none"), "" when the probe failed.
	CertCompression string
	// ClientAuth is "none", "optional" or "required"; ClientAuthCAs the CA names the server sent with its
	// request, or "empty".
	ClientAuth    string
	ClientAuthCAs []string
	// NoSNICert identifies the certificate the server sends without SNI, nil when that handshake failed.
	NoSNICert *Identity

	// NPN are the protocols the server advertised with NPN as s_client prints them ("h2, http/1.1"), "" for
	// none.
	NPN string
	// ALPN are the protocols of testssl.sh's ALPN_PROTOs the server selected when offered alone, in that order.
	ALPN []string
	// QUIC is how a QUIC handshake went (run_protocols' sub_quic, for HTTP only).
	QUIC QUICResult

	// ClientSims are what the server negotiated with testssl.sh's simulated clients, by short name
	// ("chrome_101_win10"), nil when client simulation didn't run.
	ClientSims map[string]ClientAnswer

	// HTTP is the answer to testssl.sh's HTTP request, nil when it wasn't made (no HTTP service, or a
	// required client certificate).
	HTTP *HTTPResponse

	// HTTPHeaders: the HTTP response headers could be fetched. HTTPServer is the Server header line
	// ("Server: nginx"), empty when there was none.
	HTTPHeaders bool
	HTTPServer  string

	Certs []Cert

	HSTS        HSTSWarning
	HPKPProblem bool

	Heartbleed, CCSInjection, Ticketbleed, ROBOT bool
	CRIME, POODLE, DROWN                         bool
	// BEASTUnmitigated: CBC ciphers on SSLv3/TLS 1.0 without a higher protocol.
	BEASTUnmitigated bool
	RC4Offered       bool
	InsecureRenego   bool

	// Probes holds the verdicts of checks that need a dedicated connection (Heartbleed, CCS injection,
	// ROBOT, renegotiation, ...), keyed by the testssl.sh finding ID. vulns.Needs says which ones a server
	// needs: most are decided from the facts above without connecting.
	Probes map[string]Verdict
}

// Verdict is the result of a probe as testssl.sh reports it.
type Verdict struct {
	Severity string
	Finding  string
}

// HasExtension reports whether the server sent the TLS extension, by testssl.sh's name ("heartbeat").
func (s *Server) HasExtension(name string) bool {
	for _, e := range s.Extensions {
		if n, _, _ := strings.Cut(e, "/#"); n == name {
			return true
		}
	}
	return false
}

// Offers reports whether the server is known to offer the protocol.
func (s *Server) Offers(p Protocol) bool { return s.Protocols[p] == Offered }

// HTTPResponse is what s_client printed for testssl.sh's HTTP request (GET_REQ11): service_detection and
// run_http_header send the same request, testssl.go once.
type HTTPResponse struct {
	// Path is the request's path (URL_PATH).
	Path string
	// OwnService: service_detection didn't use s_client but testssl.sh's own TLS 1.3 hello (a TLS 1.3-only
	// server and an OpenSSL without TLS 1.3), whose answer, the first application data record only, is
	// Service. Otherwise service_detection read the same answer as run_http_header, Raw.
	OwnService bool
	Service    []byte
	// Raw are the bytes the server sent, decrypted; empty when the handshake failed or nothing came.
	Raw []byte
	// Now is NOW_TIME, the local time (Unix seconds) the answer was complete. When the server didn't close
	// the connection in time, testssl.sh killed s_client after Slept seconds and took Now from before that.
	Now   int64
	Slept int
	// Chain are the certificates of that handshake, as sent: run_hpkp gets the intermediates from an
	// `s_client -showcerts` with the same hello.
	Chain [][]byte
}

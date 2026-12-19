// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package probe

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"time"

	"go.chief.tools/testssl.go/internal/ciphers"
)

// Reply is what a server answered to a ClientHello.
type Reply struct {
	// App is the server's answer to a request sent after the handshake (OpenSSLHello.Request).
	App *AppData
	// started is when the connection was opened: testssl.sh's wait for an HTTP answer counts from there.
	started time.Time

	// Version is the protocol of the ServerHello (from supported_versions for TLS 1.3), 0 without one.
	Version uint16
	Cipher  uint16
	// Compression is the compression method of the ServerHello.
	Compression byte
	SessionID   []byte
	// Extensions of the ServerHello, in the order sent.
	Extensions []uint16
	extData    map[uint16][]byte
	// Group is the key share group of a TLS 1.3 ServerHello or the curve of an ECDHE ServerKeyExchange,
	// DHBits the size of the prime of a DHE ServerKeyExchange.
	Group  uint16
	DHBits int
	// DHPrime is the prime of a DHE ServerKeyExchange, without leading zeros.
	DHPrime []byte
	// Certs are the certificates of the Certificate message (TLS 1.2 and lower), leaf first.
	Certs [][]byte
	// Staple is the OCSP response of a CertificateStatus message.
	Staple []byte
	// HelloDone: the ServerHelloDone arrived (TLS 1.2 and lower).
	HelloDone bool
	// Alert is the description of a fatal alert that came instead of a ServerHello, -1 for none.
	Alert int
	// Retried: the server sent a HelloRetryRequest, and this reply answers the second hello.
	Retried bool
	// SigAlg is the signature algorithm of the ServerKeyExchange (TLS 1.2) or the CertificateVerify
	// (TLS 1.3, decrypted), 0 if none.
	SigAlg uint16
	// EncryptedExtensions are the extensions of a decrypted TLS 1.3 EncryptedExtensions message.
	EncryptedExtensions []uint16
	// Decrypted: the encrypted part of a TLS 1.3 handshake was read up to the server's Finished.
	Decrypted bool
	// CertRequest: the server asked for a client certificate.
	CertRequest bool
	// TicketLifetime is the lifetime of the first session ticket of a completed TLS 1.3 handshake, 0 for
	// none.
	TicketLifetime int
	// Tickets are the TLS 1.3 session tickets a completed handshake got (the first with a lifetime, and any
	// before it), with what resuming needs.
	Tickets []*Ticket
	// Random is the server random of the ServerHello, Time when the reply was read (testssl.sh's TLS_NOW).
	Random []byte
	Time   time.Time
	// HRRExtensions are the extensions of a HelloRetryRequest before this reply.
	HRRExtensions []uint16
	// CertExtensions are the extensions of the certificate entries of a decrypted TLS 1.3 Certificate,
	// CertRequestExtensions those of a TLS 1.3 CertificateRequest.
	CertExtensions        []uint16
	CertRequestExtensions []uint16
	// CertRequestCAs are the distinguished names (DER) of the CertificateRequest's certificate_authorities.
	CertRequestCAs [][]byte
	// CertCompression is the algorithm of a TLS 1.3 CompressedCertificate (RFC 8879), 0 for none.
	CertCompression uint16

	// Draft is the TLS 1.3 draft version (0x7f12 to 0x7f1c) of the ServerHello, 0 for none.
	Draft uint16

	eeALPN     []byte   // the ALPN extension of a decrypted EncryptedExtensions
	raw        [][]byte // the handshake messages received, header included
	psk        []byte   // the PSK a resumption hello offered
	zlib       bool     // a zlib CompressedCertificate is read (testssl.sh's own hello, an OpenSSL with zlib)
	t13        *tls13State
	sctCert    bool // a signed_certificate_timestamp extension with the first TLS 1.3 certificate
	hrr        bool
	hrrGroup   uint16
	hrrCookie  []byte
	sawServer  bool // any bytes from the server
	tls13Hello bool
}

// SCT reports whether the server sent signed certificate timestamps in a TLS extension: in the ServerHello,
// or with the first certificate of a decrypted TLS 1.3 handshake.
func (r *Reply) SCT() bool {
	_, ok := r.extData[0x0012]
	return ok || r.sctCert
}

// OK reports whether the server answered with a ServerHello.
func (r *Reply) OK() bool { return r.Version != 0 }

// Extension returns the data of a ServerHello extension.
func (r *Reply) Extension(typ uint16) ([]byte, bool) {
	d, ok := r.extData[typ]
	return d, ok
}

// Kx is the key exchange a cipher finding shows for this handshake: testssl.sh's TLS_CIPHER_KX, or for
// TLS 1.3 the type of the group, with the bits of the group for ECDH and DH (0 otherwise).
func (r *Reply) Kx() (algo string, bits int) {
	if r.Version >= 0x0304 {
		algo, bits = groupKx(r.Group)
		return algo, bits
	}
	c, ok := ciphers.ByCode(ciphers.CodeOf([]byte{byte(r.Cipher >> 8), byte(r.Cipher)}))
	if !ok {
		return "", 0
	}
	switch c.Kx {
	case "ECDH":
		_, bits = groupKx(r.Group)
	case "DH", "EDH":
		bits = r.DHBits
	}
	return c.Kx, bits
}

// the random of a HelloRetryRequest
var hrrRandom = []byte{
	0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
	0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
}

var errMalformed = errors.New("malformed server reply")

// readReply reads records until the reply is complete: the ServerHello for TLS 1.3 (or a
// HelloRetryRequest), the ServerHelloDone below, or an alert or the end of the connection.
func readReply(c net.Conn, r *Reply) error {
	var hs []byte
	hdr := make([]byte, 5)
	for {
		if _, err := io.ReadFull(c, hdr); err != nil {
			return err
		}
		r.sawServer = true
		n := int(binary.BigEndian.Uint16(hdr[3:]))
		if n > 1<<14+2048 {
			return errMalformed
		}
		body := make([]byte, n)
		if _, err := io.ReadFull(c, body); err != nil {
			return err
		}
		switch hdr[0] {
		case 0x15: // alert
			if len(body) >= 2 && !r.OK() {
				r.Alert = int(body[1])
			}
			return nil
		case 0x14: // ChangeCipherSpec, sent by TLS 1.3 servers for middlebox compatibility
			if r.OK() && r.Version < 0x0304 {
				return nil // a resumed handshake of TLS 1.2 or lower: the server's Finished follows
			}
			continue
		case 0x16:
			hs = append(hs, body...)
		default: // application data: the encrypted part of TLS 1.3, or garbage
			return nil
		}
		for len(hs) >= 4 {
			mlen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
			if len(hs) < 4+mlen {
				break
			}
			typ, msg := hs[0], hs[4:4+mlen]
			r.raw = append(r.raw, append([]byte{}, hs[:4+mlen]...))
			hs = hs[4+mlen:]
			done, err := r.handshake(typ, msg)
			if err != nil || done {
				return err
			}
		}
	}
}

// handshake records one handshake message and reports whether the reply is complete.
func (r *Reply) handshake(typ byte, m []byte) (bool, error) {
	switch typ {
	case 2: // ServerHello
		if err := r.serverHello(m); err != nil {
			return true, err
		}
		return r.hrr || r.Version >= 0x0304, nil
	case 11: // Certificate
		if r.Version >= 0x0304 || len(m) < 3 {
			return false, nil
		}
		list := m[3:]
		for len(list) >= 3 {
			n := int(list[0])<<16 | int(list[1])<<8 | int(list[2])
			if len(list) < 3+n {
				return true, errMalformed
			}
			r.Certs = append(r.Certs, list[3:3+n])
			list = list[3+n:]
		}
	case 13: // CertificateRequest
		r.CertRequest = true
		r.certificateRequest12(m)
	case 22: // CertificateStatus
		if len(m) >= 4 && m[0] == 1 {
			r.Staple = m[4:]
		}
	case 12: // ServerKeyExchange
		r.serverKeyExchange(m)
	case 14: // ServerHelloDone
		r.HelloDone = true
		return true, nil
	}
	return false, nil
}

func (r *Reply) serverHello(m []byte) error {
	if len(m) < 2+32+1 {
		return errMalformed
	}
	version := binary.BigEndian.Uint16(m)
	r.hrr = bytes.Equal(m[2:34], hrrRandom)
	r.Random = append([]byte{}, m[2:34]...)
	r.Time = time.Now()
	p := 34
	sid := int(m[p])
	if len(m) < p+1+sid+3 {
		return errMalformed
	}
	r.SessionID = m[p+1 : p+1+sid]
	p += 1 + sid
	r.Cipher = binary.BigEndian.Uint16(m[p:])
	r.Compression = m[p+2]
	p += 3
	r.extData = map[uint16][]byte{}
	r.Extensions = nil
	if len(m) >= p+2 {
		exts := m[p+2:]
		for len(exts) >= 4 {
			t := binary.BigEndian.Uint16(exts)
			n := int(binary.BigEndian.Uint16(exts[2:]))
			if len(exts) < 4+n {
				return errMalformed
			}
			r.Extensions = append(r.Extensions, t)
			r.extData[t] = exts[4 : 4+n]
			exts = exts[4+n:]
		}
	}
	if version>>8 == 0x7f {
		r.Draft = version // drafts up to 21 put theirs in the version field
		version = 0x0304
	}
	if sv, ok := r.extData[0x002b]; ok && len(sv) == 2 {
		version = binary.BigEndian.Uint16(sv)
		if version>>8 == 0x7f {
			r.Draft = version
			version = 0x0304 // a draft
		}
	}
	if ks, ok := r.extData[0x0033]; ok && len(ks) >= 2 {
		r.Group = binary.BigEndian.Uint16(ks)
		if r.hrr {
			r.hrrGroup = r.Group
		}
	}
	if r.hrr {
		if ck, ok := r.extData[0x002c]; ok {
			r.hrrCookie = extension(0x002c, ck)
		}
		return nil
	}
	r.Version = version
	return nil
}

func (r *Reply) serverKeyExchange(m []byte) {
	c, ok := ciphers.ByCode(ciphers.CodeOf([]byte{byte(r.Cipher >> 8), byte(r.Cipher)}))
	if !ok {
		return
	}
	// the signature algorithm follows the parameters, from TLS 1.2 on
	sigAlg := func(off int) {
		if r.Version == 0x0303 && len(m) >= off+2 {
			r.SigAlg = binary.BigEndian.Uint16(m[off:])
		}
	}
	switch {
	case strings.HasPrefix(c.Kx, "ECDH"):
		if len(m) >= 4 && m[0] == 3 { // named_curve
			r.Group = binary.BigEndian.Uint16(m[1:])
			sigAlg(4 + int(m[3]))
		}
	case strings.HasPrefix(c.Kx, "DH") || c.Kx == "EDH":
		off := 0
		var fields [3][]byte // p, g, Ys
		for i := range fields {
			if len(m) < off+2 {
				return
			}
			n := int(binary.BigEndian.Uint16(m[off:]))
			if len(m) < off+2+n {
				return
			}
			fields[i] = m[off+2 : off+2+n]
			off += 2 + n
		}
		r.DHPrime = bytes.TrimLeft(fields[0], "\x00")
		if p := r.DHPrime; len(p) > 0 {
			bits := 8 * len(p)
			for mask := byte(0x80); p[0] < mask; mask >>= 1 {
				bits--
			}
			r.DHBits = bits
		}
		sigAlg(off)
	}
}

// certificateRequest12 reads the CA names of a CertificateRequest of TLS 1.2 and lower: certificate types,
// signature algorithms (TLS 1.2 only), certificate_authorities.
func (r *Reply) certificateRequest12(m []byte) {
	if len(m) < 1 || len(m) < 1+int(m[0]) {
		return
	}
	m = m[1+int(m[0]):]
	if r.Version == 0x0303 {
		if len(m) < 2 || len(m) < 2+int(binary.BigEndian.Uint16(m)) {
			return
		}
		m = m[2+int(binary.BigEndian.Uint16(m)):]
	}
	if len(m) < 2 || len(m) < 2+int(binary.BigEndian.Uint16(m)) {
		return
	}
	r.CertRequestCAs = distinguishedNames(m[2 : 2+int(binary.BigEndian.Uint16(m))])
}

// distinguishedNames splits a list of DistinguishedName (each with a two byte length).
func distinguishedNames(b []byte) [][]byte {
	var out [][]byte
	for len(b) >= 2 {
		n := int(binary.BigEndian.Uint16(b))
		if len(b) < 2+n {
			break
		}
		out = append(out, b[2:2+n])
		b = b[2+n:]
	}
	return out
}

// AppData is what the server sent after the handshake in answer to a request, decrypted, until it closed
// the connection or the wait ended.
type AppData struct {
	Data []byte
	// First is the length of the first application data record in Data (receive_app_data's first_block_only).
	First int
	// End is when the server closed the connection, or when the wait ended (TimedOut).
	End      time.Time
	TimedOut bool
}

// requester is a hello that sends a request after the handshake.
type requester interface{ request() []byte }

// httpWait is how long testssl.sh lets s_client run for the HTTP request (HEADER_MAXSLEEP, 5 s) before it
// kills it.
const httpWait = 5 * time.Second

// readApp reads records with open until the server closes the connection or sends an alert, or the
// deadline passes (asked before each record), collecting the application data.
func readApp(c net.Conn, deadline func() time.Time, open func(hdr, body []byte) (byte, []byte, error), onHandshake func([]byte)) *AppData {
	app := &AppData{}
	hdr := make([]byte, 5)
	var last time.Time
	for {
		last = deadline()
		c.SetReadDeadline(last)
		if _, err := io.ReadFull(c, hdr); err != nil {
			var ne net.Error
			app.TimedOut = errors.As(err, &ne) && ne.Timeout()
			break
		}
		n := int(binary.BigEndian.Uint16(hdr[3:]))
		if n > 1<<14+2048 {
			break
		}
		body := make([]byte, n)
		if _, err := io.ReadFull(c, body); err != nil {
			var ne net.Error
			app.TimedOut = errors.As(err, &ne) && ne.Timeout()
			break
		}
		typ, pt, err := open(hdr, body)
		if err != nil {
			break
		}
		if typ == 0x15 {
			break
		}
		if typ == 0x16 && onHandshake != nil {
			onHandshake(pt)
		}
		if typ == 0x17 {
			if len(app.Data) == 0 {
				app.First = len(pt)
			}
			app.Data = append(app.Data, pt...)
		}
	}
	app.End = time.Now()
	if app.TimedOut {
		app.End = last
	}
	return app
}

// ALPN is the protocol the server selected with ALPN, in the ServerHello or a decrypted TLS 1.3
// EncryptedExtensions; "" for none.
func (r *Reply) ALPN() string {
	b := r.extData[0x0010]
	if b == nil {
		b = r.eeALPN
	}
	// protocol_name_list with a single name
	if len(b) < 3 || int(b[2]) > len(b)-3 {
		return ""
	}
	return string(b[3 : 3+int(b[2])])
}

// NPN are the protocols the server advertised in a next_protocol_negotiation extension of its ServerHello,
// nil without one.
func (r *Reply) NPN() []string {
	b, ok := r.extData[0x3374]
	if !ok {
		return nil
	}
	out := []string{}
	for len(b) > 0 && int(b[0]) < len(b) {
		out = append(out, string(b[1:1+int(b[0])]))
		b = b[1+int(b[0]):]
	}
	return out
}

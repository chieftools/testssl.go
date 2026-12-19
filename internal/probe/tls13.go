// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package probe

import (
	"bytes"
	"compress/zlib"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"hash"
	"io"
	"net"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// TLS 1.3 encrypts everything after the ServerHello. testssl.sh decrypts it in its "all" modes, with its
// static private keys, to read the certificates and the CertificateVerify; so does this. RFC 8446 7.1.

var errUnsupportedSuite = errors.New("TLS 1.3 cipher suite can't be decrypted")

func suiteHash(suite uint16) func() hash.Hash {
	if suite == 0x1302 {
		return sha512.New384
	}
	return sha256.New
}

func expandLabel(h func() hash.Hash, secret []byte, label string, context []byte, n int) []byte {
	l := "tls13 " + label
	info := append([]byte{byte(n >> 8), byte(n), byte(len(l))}, l...)
	info = append(append(info, byte(len(context))), context...)
	out, err := hkdf.Expand(h, secret, string(info), n)
	if err != nil {
		panic(err) // only for impossible lengths
	}
	return out
}

// recordKeys protect the records of one direction.
type recordKeys struct {
	aead cipher.AEAD
	iv   []byte
	seq  uint64
}

// schedule is the TLS 1.3 key schedule of one handshake, up to the handshake secret.
type schedule struct {
	suite uint16
	h     func() hash.Hash
	hs    []byte // handshake secret
	chs   []byte // client handshake traffic secret
}

// earlySecret is the early secret of a PSK, nil for none.
func earlySecret(h func() hash.Hash, psk []byte) []byte {
	zero := make([]byte, h().Size())
	if psk == nil {
		psk = zero
	}
	early, err := hkdf.Extract(h, psk, zero)
	if err != nil {
		panic(err) // only for impossible lengths
	}
	return early
}

func (s *schedule) sum(b []byte) []byte {
	h := s.h()
	h.Write(b)
	return h.Sum(nil)
}

// newSchedule derives the handshake secrets from the PSK of a resumption (nil for none), the shared secret
// and the transcript up to the ServerHello, and returns the keys of the server's handshake records.
func newSchedule(suite uint16, psk, shared, transcript []byte) (*schedule, *recordKeys, error) {
	if suite < 0x1301 || suite > 0x1303 {
		return nil, nil, errUnsupportedSuite
	}
	s := &schedule{suite: suite, h: suiteHash(suite)}
	size := s.h().Size()
	early := earlySecret(s.h, psk)
	var err error
	if s.hs, err = hkdf.Extract(s.h, shared, expandLabel(s.h, early, "derived", s.sum(nil), size)); err != nil {
		return nil, nil, err
	}
	th := s.sum(transcript)
	s.chs = expandLabel(s.h, s.hs, "c hs traffic", th, size)
	keys, err := s.trafficKeys(expandLabel(s.h, s.hs, "s hs traffic", th, size))
	return s, keys, err
}

// trafficKeys are the record keys of a traffic secret.
func (s *schedule) trafficKeys(secret []byte) (*recordKeys, error) {
	var aead cipher.AEAD
	var err error
	switch s.suite {
	case 0x1301, 0x1302:
		n := 16
		if s.suite == 0x1302 {
			n = 32
		}
		block, err := aes.NewCipher(expandLabel(s.h, secret, "key", nil, n))
		if err != nil {
			return nil, err
		}
		if aead, err = cipher.NewGCM(block); err != nil {
			return nil, err
		}
	case 0x1303:
		if aead, err = chacha20poly1305.New(expandLabel(s.h, secret, "key", nil, 32)); err != nil {
			return nil, err
		}
	default:
		return nil, errUnsupportedSuite
	}
	return &recordKeys{aead: aead, iv: expandLabel(s.h, secret, "iv", nil, 12)}, nil
}

// master is the master secret.
func (s *schedule) master() []byte {
	size := s.h().Size()
	master, err := hkdf.Extract(s.h, make([]byte, size), expandLabel(s.h, s.hs, "derived", s.sum(nil), size))
	if err != nil {
		panic(err) // only for impossible lengths
	}
	return master
}

// serverAppKeys are the keys of the server's application records; transcript runs up to its Finished.
func (s *schedule) serverAppKeys(transcript []byte) (*recordKeys, error) {
	return s.trafficKeys(expandLabel(s.h, s.master(), "s ap traffic", s.sum(transcript), s.h().Size()))
}

func (k *recordKeys) nonce() []byte {
	nonce := append([]byte{}, k.iv...)
	var seq [8]byte
	binary.BigEndian.PutUint64(seq[:], k.seq)
	for i := range seq {
		nonce[len(nonce)-8+i] ^= seq[i]
	}
	k.seq++
	return nonce
}

// seal encrypts one record of the given content type.
func (k *recordKeys) seal(typ byte, content []byte) []byte {
	inner := append(append([]byte{}, content...), typ)
	n := len(inner) + k.aead.Overhead()
	hdr := []byte{0x17, 0x03, 0x03, byte(n >> 8), byte(n)}
	return k.aead.Seal(hdr, k.nonce(), inner, hdr)
}

// open decrypts one record and returns the content type and plaintext.
func (k *recordKeys) open(hdr, body []byte) (byte, []byte, error) {
	pt, err := k.aead.Open(nil, k.nonce(), body, hdr)
	if err != nil {
		return 0, nil, err
	}
	// TLSInnerPlaintext: content, type, zero padding
	i := len(pt) - 1
	for i >= 0 && pt[i] == 0 {
		i--
	}
	if i < 0 {
		return 0, nil, errMalformed
	}
	return pt[i], pt[:i], nil
}

// messageHash replaces the first ClientHello in the transcript after a HelloRetryRequest.
func messageHash(suite uint16, ch []byte) []byte {
	h := suiteHash(suite)()
	h.Write(ch)
	sum := h.Sum(nil)
	return append([]byte{0xfe, 0, 0, byte(len(sum))}, sum...)
}

// decryptFlight reads the server's encrypted handshake messages up to Finished: EncryptedExtensions,
// Certificate, CertificateVerify.
func (r *Reply) decryptFlight(c net.Conn, transcript []byte) error {
	key := privateKey(r.Group)
	ks, ok := r.extData[0x0033]
	if key == nil || !ok || len(ks) < 4 {
		return errNoKey
	}
	shared, err := key.shared(ks[4:])
	if err != nil {
		return err
	}
	var psk []byte
	if _, ok := r.extData[0x0029]; ok {
		psk = r.psk // the server took the PSK offered
	}
	sched, keys, err := newSchedule(r.Cipher, psk, shared, transcript)
	if err != nil {
		return err
	}
	st := &tls13State{sched: sched, transcript: append([]byte{}, transcript...)}
	var hs []byte
	hdr := make([]byte, 5)
	for {
		if _, err := io.ReadFull(c, hdr); err != nil {
			return err
		}
		n := int(binary.BigEndian.Uint16(hdr[3:]))
		if n > 1<<14+256 {
			return errMalformed
		}
		body := make([]byte, n)
		if _, err := io.ReadFull(c, body); err != nil {
			return err
		}
		switch hdr[0] {
		case 0x14:
			continue
		case 0x17:
		default:
			return errMalformed // a plaintext alert, or garbage
		}
		typ, pt, err := keys.open(hdr, body)
		if err != nil {
			return err
		}
		if typ != 0x16 {
			return errMalformed // an encrypted alert
		}
		hs = append(hs, pt...)
		for len(hs) >= 4 {
			mlen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
			if len(hs) < 4+mlen {
				break
			}
			mtyp, msg := hs[0], hs[4:4+mlen]
			st.transcript = append(st.transcript, hs[:4+mlen]...)
			hs = hs[4+mlen:]
			switch mtyp {
			case 8: // EncryptedExtensions
				if len(msg) >= 2 {
					r.EncryptedExtensions = parseExtensionTypes(msg[2:])
					r.eeALPN = extensionData(msg[2:], 0x0010)
				}
			case 11:
				r.tls13Certificate(msg)
			case 25: // CompressedCertificate: testssl.sh reads its algorithm, and with zlib the certificates
				if len(msg) >= 2 {
					r.CertCompression = binary.BigEndian.Uint16(msg)
				}
				if r.zlib && r.CertCompression == 1 {
					cert, err := inflateCertificate(msg)
					if err != nil {
						return err // parse_tls_serverhello gives up
					}
					r.tls13Certificate(cert)
				}
			case 13: // CertificateRequest: its context comes back in the client's Certificate
				r.CertRequest = true
				if len(msg) >= 1 && len(msg) >= 1+int(msg[0]) {
					st.certReqCtx = append([]byte{}, msg[1:1+int(msg[0])]...)
					if rest := msg[1+int(msg[0]):]; len(rest) >= 2 {
						exts := rest[2:]
						r.CertRequestExtensions = parseExtensionTypes(exts)
						if cas := findExtension(exts, 0x002f); len(cas) >= 2 {
							r.CertRequestCAs = distinguishedNames(cas[2:])
						}
					}
				}
			case 15: // CertificateVerify
				if len(msg) >= 2 {
					r.SigAlg = binary.BigEndian.Uint16(msg)
				}
			case 20: // Finished
				r.Decrypted = true
				r.t13 = st
				return nil
			}
		}
	}
}

// tls13Certificate reads a TLS 1.3 Certificate: the certificates, and an OCSP staple in the extensions of
// the first.
func (r *Reply) tls13Certificate(m []byte) {
	if len(m) < 1 || len(m) < 1+int(m[0])+3 {
		return
	}
	list := m[1+int(m[0])+3:]
	for len(list) >= 3 {
		n := int(list[0])<<16 | int(list[1])<<8 | int(list[2])
		if len(list) < 3+n+2 {
			return
		}
		cert := list[3 : 3+n]
		list = list[3+n:]
		en := int(binary.BigEndian.Uint16(list))
		if len(list) < 2+en {
			return
		}
		exts := list[2 : 2+en]
		list = list[2+en:]
		r.CertExtensions = append(r.CertExtensions, parseExtensionTypes(exts)...)
		if len(r.Certs) == 0 {
			if st := findExtension(exts, 0x0005); len(st) >= 4 && st[0] == 1 {
				r.Staple = st[4:]
			}
			if findExtension(exts, 0x0012) != nil {
				r.sctCert = true
			}
		}
		r.Certs = append(r.Certs, cert)
	}
}

// tls13State is what finishing a decrypted TLS 1.3 handshake needs.
type tls13State struct {
	sched      *schedule
	transcript []byte // the handshake messages up to the server's Finished
	certReqCtx []byte // the context of a CertificateRequest
}

// ticketWait is how long testssl.sh lets s_client wait for a session ticket (hold_stdin, 20 tenths).
const ticketWait = 2 * time.Second

// Ticket is a TLS 1.3 session ticket (NewSessionTicket) with the PSK to resume it.
type Ticket struct {
	Lifetime, AgeAdd uint32
	Nonce, Label     []byte
	// MaxEarlyData is the limit of its early_data extension, 0 without one.
	MaxEarlyData uint32
	// Extensions are the types of its extensions.
	Extensions []uint16
	suite      uint16
	psk        []byte
	received   time.Time
}

// parseTicket reads a NewSessionTicket; resMaster is the resumption master secret of the handshake.
func parseTicket(s *schedule, resMaster, m []byte) *Ticket {
	if len(m) < 9 || len(m) < 9+int(m[8])+2 {
		return nil
	}
	t := &Ticket{Lifetime: binary.BigEndian.Uint32(m), AgeAdd: binary.BigEndian.Uint32(m[4:]), suite: s.suite,
		received: time.Now()}
	t.Nonce = append([]byte{}, m[9:9+int(m[8])]...)
	rest := m[9+int(m[8]):]
	n := int(binary.BigEndian.Uint16(rest))
	if len(rest) < 2+n+2 {
		return nil
	}
	t.Label = append([]byte{}, rest[2:2+n]...)
	rest = rest[2+n:]
	if len(rest) >= 2+int(binary.BigEndian.Uint16(rest)) {
		exts := rest[2 : 2+int(binary.BigEndian.Uint16(rest))]
		t.Extensions = parseExtensionTypes(exts)
		if ed := findExtension(exts, 0x002a); len(ed) == 4 {
			t.MaxEarlyData = binary.BigEndian.Uint32(ed)
		}
	}
	t.psk = expandLabel(s.h, resMaster, "resumption", t.Nonce, s.h().Size())
	return t
}

// finish completes a decrypted TLS 1.3 handshake as s_client does: a ChangeCipherSpec for middlebox
// compatibility unless one went before a second ClientHello, an empty Certificate if the server asked for
// one, the Finished; then it reads session tickets until deadline and keeps the first lifetime s_client
// prints (it prints none of 0).
// finish sends the client's Finished (and req, if any) and reads until deadline. With req and a ticketUntil,
// a reply without a session ticket by deadline is read on until one comes, up to ticketUntil.
func (r *Reply) finish(c net.Conn, ccs bool, deadline time.Time, req []byte, ticketUntil time.Time) error {
	st := r.t13
	s := st.sched
	ck, err := s.trafficKeys(s.chs)
	if err != nil {
		return err
	}
	sk, err := s.serverAppKeys(st.transcript)
	if err != nil {
		return err
	}
	tr := st.transcript
	var out []byte
	if ccs {
		out = append(out, 0x14, 0x03, 0x03, 0x00, 0x01, 0x01)
	}
	if r.CertRequest {
		body := append(append([]byte{byte(len(st.certReqCtx))}, st.certReqCtx...), 0, 0, 0)
		msg := append([]byte{11, 0, byte(len(body) >> 8), byte(len(body))}, body...)
		tr = append(tr, msg...)
		out = append(out, ck.seal(0x16, msg)...)
	}
	mac := hmac.New(s.h, expandLabel(s.h, s.chs, "finished", nil, s.h().Size()))
	mac.Write(s.sum(tr))
	vd := mac.Sum(nil)
	fin := append([]byte{20, 0, 0, byte(len(vd))}, vd...)
	out = append(out, ck.seal(0x16, fin)...)
	resMaster := expandLabel(s.h, s.master(), "res master", s.sum(append(tr, fin...)), s.h().Size())
	if req != nil {
		// the request goes with the client's application keys, right after the Finished
		cak, err := s.trafficKeys(expandLabel(s.h, s.master(), "c ap traffic", s.sum(st.transcript), s.h().Size()))
		if err != nil {
			return err
		}
		out = append(out, cak.seal(0x17, req)...)
		if _, err := c.Write(out); err != nil {
			return err
		}
		var hs []byte
		var ticketAt time.Time
		until := func() time.Time {
			switch {
			case ticketUntil.IsZero():
				return deadline
			case len(r.Tickets) == 0:
				return ticketUntil
			}
			// a ticket came: a second one usually follows at once
			return later(deadline, ticketAt.Add(500*time.Millisecond))
		}
		r.App = readApp(c, until, func(hdr, body []byte) (byte, []byte, error) {
			if hdr[0] != 0x17 {
				return hdr[0], nil, nil // an alert in the clear, or a stray ChangeCipherSpec
			}
			return sk.open(hdr, body)
		}, func(pt []byte) {
			hs = append(hs, pt...)
			for len(hs) >= 4 {
				mlen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
				if len(hs) < 4+mlen {
					return
				}
				if hs[0] == 4 { // NewSessionTicket
					if t := parseTicket(s, resMaster, hs[4:4+mlen]); t != nil {
						r.Tickets = append(r.Tickets, t)
						ticketAt = time.Now()
					}
				}
				hs = hs[4+mlen:]
			}
		})
		return nil
	}
	if _, err := c.Write(out); err != nil {
		return err
	}
	c.SetReadDeadline(deadline)
	hdr := make([]byte, 5)
	var hs []byte
	for {
		if _, err := io.ReadFull(c, hdr); err != nil {
			return err
		}
		n := int(binary.BigEndian.Uint16(hdr[3:]))
		if n > 1<<14+256 {
			return errMalformed
		}
		body := make([]byte, n)
		if _, err := io.ReadFull(c, body); err != nil {
			return err
		}
		if hdr[0] != 0x17 {
			return errMalformed
		}
		typ, pt, err := sk.open(hdr, body)
		if err != nil {
			return err
		}
		switch typ {
		case 0x15:
			return nil
		case 0x16:
		default:
			continue
		}
		hs = append(hs, pt...)
		for len(hs) >= 4 {
			mlen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
			if len(hs) < 4+mlen {
				break
			}
			mtyp, msg := hs[0], hs[4:4+mlen]
			hs = hs[4+mlen:]
			if mtyp == 4 { // NewSessionTicket
				t := parseTicket(s, resMaster, msg)
				if t == nil {
					return errMalformed
				}
				r.Tickets = append(r.Tickets, t)
				if t.Lifetime > 0 {
					r.TicketLifetime = int(t.Lifetime)
					return nil
				}
			}
		}
	}
}

func parseExtensionTypes(b []byte) []uint16 {
	var out []uint16
	for len(b) >= 4 {
		n := int(binary.BigEndian.Uint16(b[2:]))
		if len(b) < 4+n {
			break
		}
		out = append(out, binary.BigEndian.Uint16(b))
		b = b[4+n:]
	}
	return out
}

// extensionData is the body of the extension of type t in an extension list, nil if it isn't there.
func extensionData(b []byte, t uint16) []byte {
	for len(b) >= 4 {
		n := int(binary.BigEndian.Uint16(b[2:]))
		if len(b) < 4+n {
			break
		}
		if binary.BigEndian.Uint16(b) == t {
			return b[4 : 4+n]
		}
		b = b[4+n:]
	}
	return nil
}

// inflateCertificate is the Certificate message of a zlib CompressedCertificate (RFC 8879), which
// parse_tls_serverhello inflates with `openssl zlib -d`; an error if it isn't as long as announced.
func inflateCertificate(msg []byte) ([]byte, error) {
	if len(msg) < 8 {
		return nil, errMalformed
	}
	want := int(msg[2])<<16 | int(msg[3])<<8 | int(msg[4])
	zr, err := zlib.NewReader(bytes.NewReader(msg[8:]))
	if err != nil {
		return nil, err
	}
	cert, err := io.ReadAll(io.LimitReader(zr, 1<<24))
	if err != nil && len(cert) != want {
		return nil, err
	}
	if len(cert) != want {
		return nil, errMalformed
	}
	return cert, nil
}

func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

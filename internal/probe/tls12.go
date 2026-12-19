// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package probe

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"hash"
	"io"
	"math/big"
	"net"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"go.chief.tools/testssl.go/internal/model"
	"go.chief.tools/testssl.go/internal/ossl"
)

// Some of run_server_defaults' answers need a completed TLS 1.2 handshake: the session ticket (it comes
// before the server's Finished), session resumption with TLS 1.2, and whether a server that asks for a
// client certificate accepts none. s_client makes these handshakes; this makes them with s_client's hello,
// offering only the suites it implements: OpenSSL's default list (ECDHE, DHE and RSA key exchange; AES-GCM,
// ChaCha20-Poly1305 and AES-CBC, with or without encrypt-then-mac).

// suite12 is what the handshake needs to know of a cipher suite. Those with an SHA-1 MAC work with TLS 1.0
// and 1.1 too, where the PRF is TLS 1.0's whatever prf says.
type suite12 struct {
	kx     string // "ECDHE", "DHE" or "RSA"
	cipher string // "gcm", "chacha", "cbc" (AES) or "3des"
	keyLen int
	mac    func() hash.Hash // for cbc
	prf    func() hash.Hash
}

var suites12 = map[uint16]suite12{
	0xc02b: {"ECDHE", "gcm", 16, nil, sha256.New}, 0xc02c: {"ECDHE", "gcm", 32, nil, sha512.New384},
	0xc02f: {"ECDHE", "gcm", 16, nil, sha256.New}, 0xc030: {"ECDHE", "gcm", 32, nil, sha512.New384},
	0x009e: {"DHE", "gcm", 16, nil, sha256.New}, 0x009f: {"DHE", "gcm", 32, nil, sha512.New384},
	0x009c: {"RSA", "gcm", 16, nil, sha256.New}, 0x009d: {"RSA", "gcm", 32, nil, sha512.New384},
	0xcca8: {"ECDHE", "chacha", 32, nil, sha256.New}, 0xcca9: {"ECDHE", "chacha", 32, nil, sha256.New},
	0xccaa: {"DHE", "chacha", 32, nil, sha256.New},
	0xc023: {"ECDHE", "cbc", 16, sha256.New, sha256.New}, 0xc024: {"ECDHE", "cbc", 32, sha512.New384, sha512.New384},
	0xc027: {"ECDHE", "cbc", 16, sha256.New, sha256.New}, 0xc028: {"ECDHE", "cbc", 32, sha512.New384, sha512.New384},
	0x0067: {"DHE", "cbc", 16, sha256.New, sha256.New}, 0x006b: {"DHE", "cbc", 32, sha256.New, sha256.New},
	0x003c: {"RSA", "cbc", 16, sha256.New, sha256.New}, 0x003d: {"RSA", "cbc", 32, sha256.New, sha256.New},
	0xc009: {"ECDHE", "cbc", 16, sha1.New, sha256.New}, 0xc00a: {"ECDHE", "cbc", 32, sha1.New, sha256.New},
	0xc013: {"ECDHE", "cbc", 16, sha1.New, sha256.New}, 0xc014: {"ECDHE", "cbc", 32, sha1.New, sha256.New},
	0x0033: {"DHE", "cbc", 16, sha1.New, sha256.New}, 0x0039: {"DHE", "cbc", 32, sha1.New, sha256.New},
	0x002f: {"RSA", "cbc", 16, sha1.New, sha256.New}, 0x0035: {"RSA", "cbc", 32, sha1.New, sha256.New},
	// 3DES, which servers that stop at TLS 1.0 or 1.1 often pick from s_client's ALL list
	0xc008: {"ECDHE", "3des", 24, sha1.New, sha256.New}, 0xc012: {"ECDHE", "3des", 24, sha1.New, sha256.New},
	0x0016: {"DHE", "3des", 24, sha1.New, sha256.New}, 0x000a: {"RSA", "3des", 24, sha1.New, sha256.New},
}

// legacyOK says whether the suite can be used with TLS 1.0 and 1.1: a CBC suite with an SHA-1 MAC.
func (st suite12) legacyOK() bool {
	return (st.cipher == "cbc" || st.cipher == "3des") && st.mac != nil && st.mac().Size() == sha1.Size
}

// canComplete12 says whether answer12 implements the protocol and suite the ServerHello r picked: TLS 1.2
// with any suite of suites12, TLS 1.0 and 1.1 with those that are legacyOK. SSLv3 isn't implemented.
func canComplete12(r *Reply) bool {
	st, ok := suites12[r.Cipher]
	switch {
	case !ok:
		return false
	case r.Version == 0x0303:
		return true
	case r.Version == 0x0301 || r.Version == 0x0302:
		return st.legacyOK()
	}
	return false
}

// prfFunc is the PRF of a protocol version: TLS 1.2's with the suite's hash, or TLS 1.0's.
type prfFunc func(secret []byte, label string, seed []byte, n int) []byte

func (st suite12) prfFor(version uint16) prfFunc {
	if version >= 0x0303 {
		return func(secret []byte, label string, seed []byte, n int) []byte {
			return prf12(st.prf, secret, label, seed, n)
		}
	}
	return prf10
}

// transcriptHash is the hash of the handshake messages for the Finished and the extended master secret:
// the PRF's hash with TLS 1.2, MD5 followed by SHA-1 before.
func (st suite12) transcriptHash(version uint16, b []byte) []byte {
	if version >= 0x0303 {
		x := st.prf()
		x.Write(b)
		return x.Sum(nil)
	}
	m, s := md5.Sum(b), sha1.Sum(b)
	return append(m[:], s[:]...)
}

// prf10 is the PRF of TLS 1.0 and 1.1 (RFC 2246 5): P_MD5 with the secret's first half XOR P_SHA-1 with its
// second half, the halves overlapping by a byte for an odd length.
func prf10(secret []byte, label string, seed []byte, n int) []byte {
	half := (len(secret) + 1) / 2
	out := prf12(md5.New, secret[:half], label, seed, n)
	x := prf12(sha1.New, secret[len(secret)-half:], label, seed, n)
	for i := range out {
		out[i] ^= x[i]
	}
	return out
}

// the curves of the TLS 1.2 handshake: OpenSSL's default list without X448, which Go lacks
var groups12 = []uint16{0x1d, 0x17, 0x18, 0x19}

func ecdhCurve(g uint16) ecdh.Curve {
	switch g {
	case 0x1d:
		return ecdh.X25519()
	case 0x17:
		return ecdh.P256()
	case 0x18:
		return ecdh.P384()
	case 0x19:
		return ecdh.P521()
	}
	return nil
}

// prf12 is the TLS 1.2 PRF (RFC 5246 5).
func prf12(h func() hash.Hash, secret []byte, label string, seed []byte, n int) []byte {
	seed = append([]byte(label), seed...)
	out := make([]byte, 0, n)
	mac := hmac.New(h, secret)
	mac.Write(seed)
	a := mac.Sum(nil)
	for len(out) < n {
		mac.Reset()
		mac.Write(a)
		mac.Write(seed)
		out = append(out, mac.Sum(nil)...)
		mac.Reset()
		mac.Write(a)
		a = mac.Sum(nil)
	}
	return out[:n]
}

// handshake12Opts says which s_client handshake to make: -tls1_2, or without a protocol option and with
// -no_tls1_3 (rangeHello); -no_ticket; -sess_in with a session.
type handshake12Opts struct {
	rangeHello bool
	noTicket   bool
}

// hs12 is the outcome of a TLS 1.2 handshake.
type hs12 struct {
	// completed: the server sent its ChangeCipherSpec and Finished after the client's.
	completed bool
	version   uint16
	sessionID []byte
	// ticket and lifetime are those of a NewSessionTicket.
	ticket   []byte
	lifetime uint32
	sawCert  bool
	// finished is the record body of the server's encrypted Finished, which TLS 1.0's IV chain goes through
	finished []byte
}

// session is what s_client would write with -sess_out: nil when OpenSSL wouldn't (no session ID, no
// ticket). Like OpenSSL, a session from a ticket is identified by the SHA-256 of the ticket.
func (h *hs12) session() (id, ticket []byte) {
	if len(h.ticket) > 0 {
		sum := sha256.Sum256(h.ticket)
		return sum[:], h.ticket
	}
	if len(h.sessionID) > 0 {
		return h.sessionID, nil
	}
	return nil, nil
}

// handshake12Hello is an s_client hello whose TLS 1.2 handshake the dialer completes.
type handshake12Hello struct {
	OpenSSLHello
	out *hs12
}

func (h handshake12Hello) withBuild(b *ossl.Build) ClientHello {
	h.OpenSSLHello = h.OpenSSLHello.withBuild(b).(OpenSSLHello)
	return h
}

func (sc *Scan) hello12(o handshake12Opts) OpenSSLHello {
	h := OpenSSLHello{Version: VersionTLS12, Ciphers: OpenSSLDefaultCiphers, Groups: groups12, SNI: sc.Target.SNI,
		NoTicket: o.noTicket}
	if o.rangeHello {
		h.Min, h.Range = VersionTLS10, true
	}
	if b := sc.ossl(); !b.TLS13 {
		// no -cipher, and s_client_options adds none for 1.0.2: its default suites and curves, of which this
		// offers those it can complete the handshake with, in 1.0.2's order
		h.Ciphers, h.Groups = nil, nil
		for _, c := range b.DefaultCiphers {
			if _, ok := suites12[c]; ok {
				h.Ciphers = append(h.Ciphers, c)
			}
		}
		for _, g := range ossl102Groups {
			if ecdhCurve(g) != nil {
				h.Groups = append(h.Groups, g)
			}
		}
	}
	return h
}

// handshake12 makes a full TLS 1.2 handshake.
func (sc *Scan) handshake12(ctx context.Context, o handshake12Opts) (*hs12, error) {
	out := &hs12{}
	r, err := sc.send(ctx, handshake12Hello{OpenSSLHello: sc.hello12(o), out: out})
	if err != nil {
		return nil, err
	}
	out.sawCert = len(r.Certs) > 0
	if out.completed && len(out.ticket) > 0 {
		sc.seen.sessionID = true // s_client prints the session ID OpenSSL makes of the ticket
	}
	return out, nil
}

// complete12 finishes the handshake whose server flight r holds; ch is the ClientHello message.
func (h handshake12Hello) complete12(c net.Conn, r *Reply, ch []byte) {
	out := h.out
	out.version, out.sessionID = r.Version, r.SessionID
	f, ok := answer12(r, ch)
	if !ok {
		return
	}
	msg := append(f.plain(), f.w.seal(0x16, f.fin)...)
	if _, err := c.Write(msg); err != nil {
		return
	}
	if h.Request != nil {
		c.SetReadDeadline(r.started.Add(httpWait))
	}
	readFinish12(c, out, nil)
	f.rd.pastFinished(out.finished)
	if h.Request == nil && out.completed {
		// s_client's SSL_shutdown at the end of its stdin: without the close_notify a server can take the
		// connection as failed and drop the session from its cache (s_server -www does)
		c.Write(f.w.seal(0x15, []byte{1, 0}))
		return
	}
	if h.Request == nil || !out.completed {
		return
	}
	if _, err := c.Write(f.w.seal(0x17, h.Request)); err != nil {
		return
	}
	r.App = readApp(c, func() time.Time { return r.started.Add(httpWait) }, f.rd.open, nil)
}

// flight12 is the client's answer to the server flight of a TLS 1.0 to 1.2 handshake, and the record
// protection that follows its ChangeCipherSpec.
type flight12 struct {
	version uint16
	flight  []byte // an empty Certificate when the server asked for one, and the ClientKeyExchange
	fin     []byte // the Finished
	vd      []byte // its verify_data, which a renegotiation repeats (RFC 5746)
	w       *writer12
	rd      *writer12 // the server's direction, past its Finished
}

// plain is the flight and the ChangeCipherSpec as records of the negotiated version, before the Finished.
func (f *flight12) plain() []byte {
	msg := recordV(0x16, f.version, f.flight)
	return append(msg, recordV(0x14, f.version, []byte{1})...)
}

// answer12 computes the answer to the server flight r of the handshake that the ClientHello message ch
// began; ok is false when it can't be completed (a suite or key exchange that isn't implemented).
func answer12(r *Reply, ch []byte) (*flight12, bool) {
	st, ok := suites12[r.Cipher]
	switch {
	case !ok || !r.HelloDone:
		return nil, false
	case !canComplete12(r):
		return nil, false
	}
	prf := st.prfFor(r.Version)
	transcript := append([]byte{}, ch...)
	var ske []byte
	for _, m := range r.raw {
		transcript = append(transcript, m...)
		if m[0] == 12 {
			ske = m[4:]
		}
	}
	pms, cke := keyExchange12(st.kx, ske, r.Certs)
	if pms == nil {
		return nil, false
	}
	var flight []byte
	if r.CertRequest {
		flight = append(flight, 11, 0, 0, 3, 0, 0, 0) // an empty Certificate
	}
	flight = append(flight, 16, byte(len(cke)>>16), byte(len(cke)>>8), byte(len(cke)))
	flight = append(flight, cke...)
	transcript = append(transcript, flight...)
	sum := func(b []byte) []byte { return st.transcriptHash(r.Version, b) }
	var master []byte
	clientRandom := ch[6:38]
	if _, ems := r.Extension(0x0017); ems {
		master = prf(pms, "extended master secret", sum(transcript), 48)
	} else {
		master = prf(pms, "master secret", append(append([]byte{}, clientRandom...), r.Random...), 48)
	}
	w := newWriter12(st, r.Version, master, clientRandom, r.Random, r.Extension, false)
	rd := newWriter12(st, r.Version, master, clientRandom, r.Random, r.Extension, true)
	if w == nil || rd == nil {
		return nil, false
	}
	rd.seq = 1 // the server's Finished is record 0
	vd := prf(master, "client finished", sum(transcript), 12)
	return &flight12{version: r.Version, flight: flight, fin: append([]byte{20, 0, 0, 12}, vd...), vd: vd, w: w,
		rd: rd}, true
}

// recordV is a record of the protocol version v.
func recordV(typ byte, v uint16, body []byte) []byte {
	return append([]byte{typ, byte(v >> 8), byte(v), byte(len(body) >> 8), byte(len(body))}, body...)
}

// keyExchange12 returns the premaster secret and the body of the ClientKeyExchange.
func keyExchange12(kx string, ske []byte, certs [][]byte) (pms, cke []byte) {
	switch kx {
	case "ECDHE":
		if len(ske) < 4 || ske[0] != 3 || len(ske) < 4+int(ske[3]) {
			return nil, nil
		}
		curve := ecdhCurve(binary.BigEndian.Uint16(ske[1:]))
		if curve == nil {
			return nil, nil
		}
		peer, err := curve.NewPublicKey(ske[4 : 4+int(ske[3])])
		if err != nil {
			return nil, nil
		}
		key, err := curve.GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil
		}
		shared, err := key.ECDH(peer)
		if err != nil {
			return nil, nil
		}
		pub := key.PublicKey().Bytes()
		return shared, append([]byte{byte(len(pub))}, pub...)
	case "DHE":
		var f [3][]byte
		off := 0
		for i := range f {
			if len(ske) < off+2 || len(ske) < off+2+int(binary.BigEndian.Uint16(ske[off:])) {
				return nil, nil
			}
			n := int(binary.BigEndian.Uint16(ske[off:]))
			f[i], off = ske[off+2:off+2+n], off+2+n
		}
		p, g, ys := new(big.Int).SetBytes(f[0]), new(big.Int).SetBytes(f[1]), new(big.Int).SetBytes(f[2])
		if p.Sign() == 0 {
			return nil, nil
		}
		x, err := rand.Int(rand.Reader, p)
		if err != nil {
			return nil, nil
		}
		yc := new(big.Int).Exp(g, x, p).Bytes()
		return new(big.Int).Exp(ys, x, p).Bytes(), append(u16(len(yc)), yc...)
	case "RSA":
		if len(certs) == 0 {
			return nil, nil
		}
		cert, err := x509.ParseCertificate(certs[0])
		if err != nil {
			return nil, nil
		}
		pub, ok := cert.PublicKey.(*rsa.PublicKey)
		if !ok {
			return nil, nil
		}
		pms = make([]byte, 48)
		pms[0], pms[1] = 3, 3
		if _, err := rand.Read(pms[2:]); err != nil {
			return nil, nil
		}
		enc, err := rsa.EncryptPKCS1v15(rand.Reader, pub, pms)
		if err != nil {
			return nil, nil
		}
		return pms, append(u16(len(enc)), enc...)
	}
	return nil, nil
}

// writer12 protects the client's records.
type writer12 struct {
	st      suite12
	version uint16
	// iv is TLS 1.0's IV for CBC: from the key block, then the last ciphertext block of the previous record
	iv     []byte
	aead   cipher.AEAD
	block  cipher.Block
	salt   []byte // GCM: the implicit part of the nonce; ChaCha20: the IV
	macKey []byte
	etm    bool
	seq    uint64
}

// newWriter12 makes the record protection of the client's direction, or of the server's with server.
func newWriter12(st suite12, version uint16, master, clientRandom, serverRandom []byte, ext func(uint16) ([]byte, bool),
	server bool) *writer12 {
	macLen := 0
	if st.mac != nil {
		macLen = st.mac().Size()
	}
	ivLen := 0
	switch st.cipher {
	case "gcm":
		ivLen = 4
	case "chacha":
		ivLen = 12
	case "cbc":
		if version < 0x0302 {
			ivLen = aes.BlockSize
		}
	case "3des":
		if version < 0x0302 {
			ivLen = des.BlockSize
		}
	}
	kb := st.prfFor(version)(master, "key expansion", append(append([]byte{}, serverRandom...), clientRandom...),
		2*macLen+2*st.keyLen+2*ivLen)
	// key block: client MAC key, server MAC key, client key, server key, client IV, server IV
	side := 0
	if server {
		side = 1
	}
	w := &writer12{st: st, version: version, macKey: kb[side*macLen : (side+1)*macLen]}
	key := kb[2*macLen+side*st.keyLen : 2*macLen+(side+1)*st.keyLen]
	iv := kb[2*macLen+2*st.keyLen+side*ivLen : 2*macLen+2*st.keyLen+(side+1)*ivLen]
	var err error
	switch st.cipher {
	case "gcm":
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil
		}
		if w.aead, err = cipher.NewGCM(block); err != nil {
			return nil
		}
		w.salt = iv
	case "chacha":
		if w.aead, err = chacha20poly1305.New(key); err != nil {
			return nil
		}
		w.salt = iv
	case "cbc", "3des":
		if st.cipher == "cbc" {
			w.block, err = aes.NewCipher(key)
		} else {
			w.block, err = des.NewTripleDESCipher(key)
		}
		if err != nil {
			return nil
		}
		_, w.etm = ext(0x0016)
		if ivLen > 0 {
			w.iv = append([]byte{}, iv...)
		}
	}
	return w
}

// seal protects one record (RFC 5246 6.2.3, RFC 7366 for encrypt-then-mac, RFC 7905 for ChaCha20).
func (w *writer12) seal(typ byte, pt []byte) []byte {
	var seq [8]byte
	binary.BigEndian.PutUint64(seq[:], w.seq)
	w.seq++
	v := w.version
	ad := func(n int) []byte {
		return append(append([]byte{}, seq[:]...), typ, byte(v>>8), byte(v), byte(n>>8), byte(n))
	}
	switch {
	case w.aead != nil && w.st.cipher == "gcm":
		nonce := append(append([]byte{}, w.salt...), seq[:]...)
		return recordV(typ, v, w.aead.Seal(append([]byte{}, seq[:]...), nonce, pt, ad(len(pt))))
	case w.aead != nil:
		nonce := append([]byte{}, w.salt...)
		for i := range seq {
			nonce[4+i] ^= seq[i]
		}
		return recordV(typ, v, w.aead.Seal(nil, nonce, pt, ad(len(pt))))
	}
	bs := w.block.BlockSize()
	iv := w.iv // TLS 1.0: implicit
	if iv == nil {
		iv = make([]byte, bs)
		if _, err := rand.Read(iv); err != nil {
			return nil
		}
	}
	mac := hmac.New(w.st.mac, w.macKey)
	data := append([]byte{}, pt...)
	if !w.etm {
		mac.Write(ad(len(pt)))
		mac.Write(pt)
		data = mac.Sum(data)
	}
	pad := bs - len(data)%bs
	for i := 0; i < pad; i++ {
		data = append(data, byte(pad-1))
	}
	ct := make([]byte, len(data))
	cipher.NewCBCEncrypter(w.block, iv).CryptBlocks(ct, data)
	body := append(iv, ct...)
	if w.iv != nil {
		body = ct
		w.iv = append([]byte{}, ct[len(ct)-bs:]...)
	}
	if w.etm {
		mac.Write(ad(len(body)))
		mac.Write(body)
		body = mac.Sum(body)
	}
	return recordV(typ, v, body)
}

// pastFinished takes the server's Finished record, which isn't opened, into TLS 1.0's IV chain: its last
// ciphertext block is the IV of the next record.
func (w *writer12) pastFinished(body []byte) {
	if w.iv == nil {
		return
	}
	if w.etm {
		body = body[:max(0, len(body)-w.st.mac().Size())]
	}
	if n := len(w.iv); len(body) >= n {
		w.iv = append([]byte{}, body[len(body)-n:]...)
	}
}

// open removes the protection of one record of the server; MACs are not checked (testssl.sh only reads).
func (w *writer12) open(hdr, body []byte) (byte, []byte, error) {
	typ := hdr[0]
	if typ == 0x15 && w.seq == 0 {
		return typ, body, nil
	}
	var seq [8]byte
	binary.BigEndian.PutUint64(seq[:], w.seq)
	w.seq++
	ad := func(n int) []byte {
		return append(append([]byte{}, seq[:]...), typ, hdr[1], hdr[2], byte(n>>8), byte(n))
	}
	switch {
	case w.aead != nil && w.st.cipher == "gcm":
		if len(body) < 8+w.aead.Overhead() {
			return 0, nil, errMalformed
		}
		nonce := append(append([]byte{}, w.salt...), body[:8]...)
		pt, err := w.aead.Open(nil, nonce, body[8:], ad(len(body)-8-w.aead.Overhead()))
		return typ, pt, err
	case w.aead != nil:
		if len(body) < w.aead.Overhead() {
			return 0, nil, errMalformed
		}
		nonce := append([]byte{}, w.salt...)
		for i := range seq {
			nonce[4+i] ^= seq[i]
		}
		pt, err := w.aead.Open(nil, nonce, body, ad(len(body)-w.aead.Overhead()))
		return typ, pt, err
	}
	bs, macLen := w.block.BlockSize(), w.st.mac().Size()
	if w.etm {
		if len(body) < macLen {
			return 0, nil, errMalformed
		}
		body = body[:len(body)-macLen]
	}
	iv := w.iv // TLS 1.0: implicit
	if iv == nil {
		if len(body) < bs {
			return 0, nil, errMalformed
		}
		iv, body = body[:bs], body[bs:]
	}
	if len(body) < bs || len(body)%bs != 0 {
		return 0, nil, errMalformed
	}
	if w.iv != nil {
		w.iv = append([]byte{}, body[len(body)-bs:]...)
	}
	pt := make([]byte, len(body))
	cipher.NewCBCDecrypter(w.block, iv).CryptBlocks(pt, body)
	pad := int(pt[len(pt)-1]) + 1
	if pad > len(pt) {
		return 0, nil, errMalformed
	}
	pt = pt[:len(pt)-pad]
	if !w.etm {
		if len(pt) < macLen {
			return 0, nil, errMalformed
		}
		pt = pt[:len(pt)-macLen]
	}
	return typ, pt, nil
}

// readFinish12 reads the server's answer to the client's Finished: a NewSessionTicket, its
// ChangeCipherSpec and Finished, or an alert. open removes the protection of the records before the
// ChangeCipherSpec (a renegotiation); nil when there is none.
func readFinish12(c net.Conn, out *hs12, open func(hdr, body []byte) (byte, []byte, error)) {
	hdr := make([]byte, 5)
	var hs []byte
	ccs := false
	for {
		if _, err := io.ReadFull(c, hdr); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(hdr[3:]))
		if n > 1<<14+2048 {
			return
		}
		body := make([]byte, n)
		if _, err := io.ReadFull(c, body); err != nil {
			return
		}
		typ := hdr[0]
		if open != nil && !ccs {
			var err error
			if typ, body, err = open(hdr, body); err != nil {
				return
			}
		}
		switch typ {
		case 0x14:
			ccs = true
		case 0x16:
			if ccs {
				out.completed = true // the encrypted Finished
				out.finished = body
				return
			}
			hs = append(hs, body...)
			for len(hs) >= 4 {
				mlen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
				if len(hs) < 4+mlen {
					break
				}
				if m := hs[4 : 4+mlen]; hs[0] == 4 && len(m) >= 6 { // NewSessionTicket
					out.lifetime = binary.BigEndian.Uint32(m)
					if tl := int(binary.BigEndian.Uint16(m[4:])); len(m) >= 6+tl {
						out.ticket = append([]byte{}, m[6:6+tl]...)
					}
				}
				hs = hs[4+mlen:]
			}
		default:
			return // an alert
		}
	}
}

// resume12 is sub_session_resumption with TLS 1.2: a full handshake for the session (-no_ticket by ID),
// then a hello resuming it; the ServerHello tells whether the server did (it repeats the session ID).
func (sc *Scan) resume12(ctx context.Context, byID bool) (model.Verdict, error) {
	o := handshake12Opts{noTicket: byID}
	first, err := sc.handshake12(ctx, o)
	if err != nil {
		return model.Verdict{}, err
	}
	if !first.completed && !first.sawCert {
		return resumeConnect, nil
	}
	id, ticket := first.session()
	if !first.completed || id == nil {
		if byID {
			return resumeNotSupported, nil // OpenSSL wrote no session
		}
		return resumeConnect, nil // s_client can't read the empty session file
	}
	h := sc.hello12(o)
	h.SessionID, h.TicketData = id, ticket
	r, err := sc.send(ctx, h)
	if err != nil {
		return model.Verdict{}, err
	}
	if !r.OK() {
		return resumeConnect, nil
	}
	if bytes.Equal(r.SessionID, id) {
		return resumeSupported, nil
	}
	return resumeNotSupported, nil
}

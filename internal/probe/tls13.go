package probe

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"hash"
	"io"
	"net"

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

// serverHandshakeKeys derives the keys of the server's handshake records from the shared secret and the
// transcript up to the ServerHello.
func serverHandshakeKeys(suite uint16, shared, transcript []byte) (*recordKeys, error) {
	h := suiteHash(suite)
	size := h().Size()
	zero := make([]byte, size)
	early, err := hkdf.Extract(h, zero, zero)
	if err != nil {
		return nil, err
	}
	empty := h()
	derived := expandLabel(h, early, "derived", empty.Sum(nil), size)
	hs, err := hkdf.Extract(h, shared, derived)
	if err != nil {
		return nil, err
	}
	th := h()
	th.Write(transcript)
	secret := expandLabel(h, hs, "s hs traffic", th.Sum(nil), size)

	var aead cipher.AEAD
	switch suite {
	case 0x1301, 0x1302:
		n := 16
		if suite == 0x1302 {
			n = 32
		}
		block, err := aes.NewCipher(expandLabel(h, secret, "key", nil, n))
		if err != nil {
			return nil, err
		}
		if aead, err = cipher.NewGCM(block); err != nil {
			return nil, err
		}
	case 0x1303:
		if aead, err = chacha20poly1305.New(expandLabel(h, secret, "key", nil, 32)); err != nil {
			return nil, err
		}
	default:
		return nil, errUnsupportedSuite
	}
	return &recordKeys{aead: aead, iv: expandLabel(h, secret, "iv", nil, 12)}, nil
}

// open decrypts one record and returns the content type and plaintext.
func (k *recordKeys) open(hdr, body []byte) (byte, []byte, error) {
	nonce := append([]byte{}, k.iv...)
	var seq [8]byte
	binary.BigEndian.PutUint64(seq[:], k.seq)
	for i := range seq {
		nonce[len(nonce)-8+i] ^= seq[i]
	}
	k.seq++
	pt, err := k.aead.Open(nil, nonce, body, hdr)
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
	keys, err := serverHandshakeKeys(r.Cipher, shared, transcript)
	if err != nil {
		return err
	}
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
			hs = hs[4+mlen:]
			switch mtyp {
			case 8: // EncryptedExtensions
				if len(msg) >= 2 {
					r.EncryptedExtensions = parseExtensionTypes(msg[2:])
				}
			case 11:
				r.tls13Certificate(msg)
			case 15: // CertificateVerify
				if len(msg) >= 2 {
					r.SigAlg = binary.BigEndian.Uint16(msg)
				}
			case 20: // Finished
				r.Decrypted = true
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
		if len(r.Certs) == 0 {
			if st := findExtension(exts, 0x0005); len(st) >= 4 && st[0] == 1 {
				r.Staple = st[4:]
			}
		}
		r.Certs = append(r.Certs, cert)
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

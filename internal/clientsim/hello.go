// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package clientsim

import (
	"encoding/hex"
	"errors"

	"github.com/chieftools/testssl.go/internal/ciphers"
)

// Hello is what matters of a client's ClientHello for predicting the negotiation. testssl.sh replays the
// recorded handshake bytes, so these are the client's real offers (the text fields of client-simulation.txt
// are only used with --ssl-native).
type Hello struct {
	Version     uint16   // legacy_version of the ClientHello
	Versions    []uint16 // supported_versions extension, client order
	Ciphers     []string // cipher suite codes (see ciphers.CodeOf), client order, GREASE removed
	Groups      []uint16 // supported_groups, client order, GREASE removed
	KeyShares   []uint16 // groups with a key share
	SigAlgs     []uint16
	HasSNI      bool
	Compression []byte
	Extensions  []uint16 // extension types, client order, GREASE removed
}

var errShort = errors.New("clienthello too short")

func isGREASE(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

// ParseHello parses the hex of a TLS record holding a ClientHello.
func ParseHello(hexBytes string) (*Hello, error) {
	b, err := hex.DecodeString(hexBytes)
	if err != nil {
		return nil, err
	}
	r := reader{b: b}
	r.skip(5) // record header
	r.skip(4) // handshake header
	h := &Hello{Version: r.u16()}
	r.skip(32)
	r.skip(int(r.u8()))
	cs := r.sub(int(r.u16()))
	for cs.len() >= 2 {
		c := cs.bytes(2)
		if v := uint16(c[0])<<8 | uint16(c[1]); !isGREASE(v) && v != 0x00ff && v != 0x5600 {
			h.Ciphers = append(h.Ciphers, ciphers.CodeOf(c))
		}
	}
	h.Compression = r.bytes(int(r.u8()))
	if r.len() < 2 {
		return h, r.err
	}
	ext := r.sub(int(r.u16()))
	for ext.len() >= 4 {
		typ, data := ext.u16(), ext.sub(int(ext.u16()))
		if !isGREASE(typ) {
			h.Extensions = append(h.Extensions, typ)
		}
		switch typ {
		case 0:
			h.HasSNI = true
		case 10:
			l := data.sub(int(data.u16()))
			for l.len() >= 2 {
				if g := l.u16(); !isGREASE(g) {
					h.Groups = append(h.Groups, g)
				}
			}
		case 13:
			l := data.sub(int(data.u16()))
			for l.len() >= 2 {
				h.SigAlgs = append(h.SigAlgs, l.u16())
			}
		case 43:
			l := data.sub(int(data.u8()))
			for l.len() >= 2 {
				if v := l.u16(); !isGREASE(v) {
					h.Versions = append(h.Versions, v)
				}
			}
		case 51:
			l := data.sub(int(data.u16()))
			for l.len() >= 4 {
				g := l.u16()
				l.skip(int(l.u16()))
				if !isGREASE(g) {
					h.KeyShares = append(h.KeyShares, g)
				}
			}
		}
	}
	return h, r.err
}

// Highest returns the highest protocol version the client offers.
func (h *Hello) Highest() uint16 {
	best := h.Version
	for _, v := range h.Versions {
		if v > best && v <= 0x0304 {
			best = v
		}
	}
	return best
}

// GroupNames maps TLS group IDs to the names testssl.sh shows.
var GroupNames = map[uint16]string{
	0x0017: "prime256v1", 0x0018: "secp384r1", 0x0019: "secp521r1", 0x001d: "X25519", 0x001e: "X448",
	0x0100: "ffdhe2048", 0x0101: "ffdhe3072", 0x0102: "ffdhe4096", 0x0103: "ffdhe6144", 0x0104: "ffdhe8192",
	0x11eb: "SecP256r1MLKEM768", 0x11ec: "X25519MLKEM768", 0x11ed: "SecP384r1MLKEM1024",
	0x6399: "X25519Kyber768Draft00", 0x0016: "secp256k1", 0x001a: "brainpoolP256r1", 0x001b: "brainpoolP384r1",
	0x001c: "brainpoolP512r1",
}

type reader struct {
	b   []byte
	err error
}

func (r *reader) len() int { return len(r.b) }
func (r *reader) bytes(n int) []byte {
	if n > len(r.b) {
		r.err, r.b = errShort, nil
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}
func (r *reader) skip(n int) { r.bytes(n) }
func (r *reader) u8() byte {
	if b := r.bytes(1); b != nil {
		return b[0]
	}
	return 0
}
func (r *reader) u16() uint16 {
	if b := r.bytes(2); b != nil {
		return uint16(b[0])<<8 | uint16(b[1])
	}
	return 0
}
func (r *reader) sub(n int) *reader { return &reader{b: r.bytes(n)} }

// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package probe

import (
	"encoding/binary"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"go.chief.tools/testssl.go/internal/ossl"
	"go.chief.tools/testssl.go/upstream"
)

// Version bytes of Hello.Version, testssl.sh's tls_low_byte.
const (
	VersionSSL3  byte = 0x00
	VersionTLS10 byte = 0x01
	VersionTLS11 byte = 0x02
	VersionTLS12 byte = 0x03
	VersionTLS13 byte = 0x04
)

// SCSVRenegotiation is TLS_EMPTY_RENEGOTIATION_INFO_SCSV, which testssl.sh appends to most cipher lists.
const SCSVRenegotiation uint16 = 0x00ff

// Hello is a ClientHello as testssl.sh's prepare_tls_clienthello builds it.
type Hello struct {
	// Version is testssl.sh's tls_low_byte: 0 for SSLv3 up to 4 for TLS 1.3.
	Version byte
	// Ciphers in the order offered, including any SCSV.
	Ciphers []uint16
	// Mode is testssl.sh's process_full argument: "", "ephemeralkey", "all" or "all+". It selects the
	// supported groups of a TLS 1.3 hello without ECC ciphers.
	Mode string
	// Extra are additional extensions, encoded; an extension type in Extra replaces the default one.
	Extra []byte
	// Compression offers DEFLATE and LZS as well as NULL (SSLv3 to TLS 1.2 only).
	Compression bool
	// SNI is the server name; empty sends no server_name extension.
	SNI string
	// KeyShareExt is testssl.sh's KEY_SHARE_EXTN_NR, the extension type of the key shares: 0x0033, or 0x0028
	// as TLS 1.3 drafts up to 22 had it. 0 means 0x0033.
	KeyShareExt uint16
	// Build is testssl.sh's OpenSSL, which decides the groups of a hello whose reply is decrypted (it
	// derives the key); Scan.send sets the scan's.
	Build *ossl.Build
	// Request, for a TLS 1.3 hello whose reply is decrypted, is sent after the handshake is finished, as
	// tls_sockets with close_connection=false followed by send_app_data and receive_app_data does.
	Request []byte
}

func (h Hello) withBuild(b *ossl.Build) ClientHello {
	if h.Build == nil {
		h.Build = b
	}
	return h
}

// the ClientHello random testssl.sh always sends
var helloRandom = []byte{
	0x54, 0x51, 0x1e, 0x7a, 0xde, 0xad, 0xbe, 0xef, 0x31, 0x33, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00,
	0xcf, 0xbd, 0x39, 0x04, 0xcc, 0x16, 0x0b, 0x85, 0x03, 0x90, 0x9f, 0x77, 0x04, 0x33, 0xd4, 0xde,
}

// and the session ID of its TLS 1.3 hellos
var helloSessionID = []byte{
	0x44, 0xb8, 0x92, 0x56, 0xaf, 0x74, 0x52, 0x9e, 0xd8, 0xcf, 0x52, 0x14, 0xc8, 0xaf, 0xd8, 0x34,
	0x0b, 0xe7, 0x7f, 0xeb, 0x86, 0x01, 0x84, 0x50, 0x5d, 0xe4, 0xa1, 0x6a, 0x09, 0x3b, 0xbf, 0x6e,
}

var (
	sigAlgsTLS12 = []uint16{0x0601, 0x0602, 0x0603, 0x0501, 0x0502, 0x0503, 0x0401, 0x0402, 0x0403,
		0x0301, 0x0302, 0x0303, 0x0201, 0x0202, 0x0203,
		0x0804, 0x0805, 0x0806, 0x0807, 0x0808, 0x0809, 0x080a, 0x080b}
	sigAlgsTLS13 = []uint16{0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501,
		0x0601, 0x0809, 0x080a, 0x080b, 0x0807, 0x0808, 0x0201, 0x0203,
		0x0708, 0x0904, 0x0905, 0x0906, 0x081a, 0x081b, 0x081c, 0x0911,
		0x0912, 0x0913, 0x0914, 0x0915, 0x0916, 0x0917, 0x0918, 0x0919,
		0x091a, 0x091b, 0x091c}
	// groupsECC is offered with any ECC cipher suite, whatever the version
	groupsECC = []uint16{0x0e, 0x0d, 0x19, 0x1c, 0x1e, 0x0b, 0x0c, 0x1b,
		0x18, 0x09, 0x0a, 0x1a, 0x16, 0x17, 0x1d, 0x08,
		0x06, 0x07, 0x14, 0x15, 0x04, 0x05, 0x12, 0x13,
		0x01, 0x02, 0x03, 0x0f, 0x10, 0x11, 0x100, 0x101}
	// groupsTLS13 is offered by TLS 1.3 hellos without ECC ciphers (process_full not "all")
	groupsTLS13 = []uint16{0x1d, 0x17, 0x1e, 0x18, 0x19, 0x1f, 0x20, 0x21,
		0x100, 0x101, 0x200, 0x201, 0x202, 0x11e9, 0x11ea, 0x11eb,
		0x11ec, 0x11ed, 0x6399, 0x29, 0x11ee, 0x11ef}
)

// groupsTLS13AllPlus is the "all+" list: only the groups testssl.sh's OpenSSL can derive a key with
// (HAS_X25519, HAS_X448, HAS_PKUTIL_DECAP), X25519 and X448 early.
func groupsTLS13AllPlus(b *ossl.Build) []uint16 {
	var g []uint16
	if b.X25519 {
		g = append(g, 0x1d)
	}
	g = append(g, 0x17)
	if b.X448 {
		g = append(g, 0x1e)
	}
	g = append(g, 0x18, 0x19, 0x1f, 0x20, 0x21, 0x100, 0x101)
	if b.PkeyutlDecap && b.MLKEM() {
		if b.X25519 {
			g = append(g, 0x11ea, 0x11ec)
		}
		if b.X448 {
			g = append(g, 0x11ef)
		}
		g = append(g, 0x200, 0x201, 0x202, 0x11e9, 0x11eb, 0x11ed)
	}
	return g
}

// groupsTLS13All is the "all" list: every group, but X25519 and X448 at the end if testssl.sh's OpenSSL
// can't use them.
func groupsTLS13All(b *ossl.Build) []uint16 {
	var g []uint16
	if b.X25519 {
		g = append(g, 0x1d)
	}
	g = append(g, 0x17)
	if b.X448 {
		g = append(g, 0x1e)
	}
	g = append(g, 0x18, 0x19, 0x1f, 0x20, 0x21, 0x100, 0x101)
	if !b.X25519 {
		g = append(g, 0x1d)
	}
	if !b.X448 {
		g = append(g, 0x1e)
	}
	return append(g, 0x200, 0x201, 0x202, 0x11e9, 0x11ea, 0x11eb, 0x11ec, 0x11ed, 0x6399, 0x29, 0x11ee, 0x11ef)
}

// isECC is ecc_cipher_suite_found's test for one cipher suite.
func isECC(c uint16) bool {
	hi, lo := byte(c>>8), byte(c)
	switch hi {
	case 0xc0:
		return lo >= 0x01 && lo <= 0x19 || lo >= 0x23 && lo <= 0x3b || lo >= 0x48 && lo <= 0x4f ||
			lo >= 0x5c && lo <= 0x63 || lo >= 0x70 && lo <= 0x79 || lo >= 0x86 && lo <= 0x8d ||
			lo >= 0x9a && lo <= 0x9b || lo >= 0xac && lo <= 0xaf
	case 0xcc:
		return lo == 0xa8 || lo == 0xa9 || lo == 0xac || lo == 0x13 || lo == 0x14
	}
	return false
}

func u16(v int) []byte { return []byte{byte(v >> 8), byte(v)} }

func extension(typ uint16, body []byte) []byte {
	return append(append(u16(int(typ)), u16(len(body))...), body...)
}

func list16(vals []uint16) []byte {
	b := u16(2 * len(vals))
	for _, v := range vals {
		b = append(b, byte(v>>8), byte(v))
	}
	return b
}

// extensionTypes lists the types of encoded extensions.
func extensionTypes(b []byte) map[uint16]bool {
	types := map[uint16]bool{}
	for len(b) >= 4 {
		types[binary.BigEndian.Uint16(b)] = true
		n := int(binary.BigEndian.Uint16(b[2:]))
		if len(b) < 4+n {
			break
		}
		b = b[4+n:]
	}
	return types
}

// Record returns the ClientHello in a handshake record, as testssl.sh sends it.
func (h Hello) Record() []byte {
	v := h.Version
	b := h.Build.Or()
	ecc := false
	if v <= VersionTLS12 {
		for _, c := range h.Ciphers {
			if isECC(c) {
				ecc = true
				break
			}
		}
	}
	extra := extensionTypes(h.Extra)

	var exts []byte
	if v != VersionSSL3 {
		var groups []uint16
		switch {
		case ecc:
			groups = groupsECC
		case v > VersionTLS12 && h.Mode == "all+":
			groups = groupsTLS13AllPlus(b)
		case v > VersionTLS12 && strings.Contains(h.Mode, "all"):
			groups = groupsTLS13All(b)
		case v > VersionTLS12:
			groups = groupsTLS13
		}
		// a supported_groups extension in Extra decides the key shares
		keyShareGroups := groups
		if g := findExtension(h.Extra, 0x000a); g != nil && len(g) >= 2 {
			keyShareGroups = nil
			for i := 2; i+1 < len(g); i += 2 {
				keyShareGroups = append(keyShareGroups, binary.BigEndian.Uint16(g[i:]))
			}
		}

		add := func(typ uint16, body []byte) {
			if !extra[typ] {
				exts = append(exts, extension(typ, body)...)
			}
		}
		if h.SNI != "" {
			name := []byte(h.SNI)
			add(0x0000, append(append(u16(len(name)+3), 0, byte(len(name)>>8), byte(len(name))), name...))
		}
		if v >= VersionTLS13 {
			// supported_versions: 0304 with the drafts, then down to 0300
			var vers []byte
			for i := int(v); i >= 0; i-- {
				if i == 4 {
					vers = append(vers, 0x03, 0x04, 0x7f, 0x1c, 0x7f, 0x1b, 0x7f, 0x1a, 0x7f, 0x19, 0x7f, 0x18, 0x7f, 0x17)
				} else {
					vers = append(vers, 0x03, byte(i))
				}
			}
			add(0x002b, append([]byte{byte(len(vers))}, vers...))
			add(0x002d, []byte{0x01, 0x01}) // psk_key_exchange_modes: psk_dhe_ke
		}
		add(0x0023, nil) // session_ticket
		if !extra[0x0010] {
			add(0x3374, nil) // next protocol negotiation, not with ALPN
		}
		if v >= VersionTLS12 {
			if v <= VersionTLS12 {
				add(0x000d, list16(sigAlgsTLS12))
			} else {
				add(0x000d, list16(sigAlgsTLS13))
			}
		}
		if groups != nil {
			add(0x000a, list16(groups))
		}
		if v > VersionTLS12 {
			skip := map[uint16]bool{}
			if h.Mode == "all" {
				// generate_key_share_extension: no X25519 or X448 key share but for the first group if the
				// reply must be decrypted and testssl.sh's OpenSSL can't
				skip[0x1d], skip[0x1e] = !b.X25519, !b.X448
			}
			if ks := keySharesSkip(keyShareGroups, skip); ks != nil {
				if h.KeyShareExt != 0 {
					add(h.KeyShareExt, ks)
				} else {
					add(0x0033, ks)
				}
			}
		}
		if ecc || v > VersionTLS12 {
			add(0x000b, []byte{0x01, 0x00}) // EC point formats: uncompressed
		}
		if v >= VersionTLS13 {
			// compress_certificate: all methods when the reply needn't be decrypted; when it must, zlib if
			// testssl.sh's OpenSSL can decompress it (HAS_ZLIB: 1.0.2-bad can, 3.5.9 can't)
			switch {
			case !strings.Contains(h.Mode, "all"):
				add(0x001b, []byte{0x06, 0x00, 0x01, 0x00, 0x02, 0x00, 0x03})
			case b.Zlib:
				add(0x001b, []byte{0x02, 0x00, 0x01})
			}
		}
		exts = append(exts, h.Extra...)
		if !extra[0x000f] {
			exts = append(exts, extension(0x000f, []byte{0x01})...) // heartbeat
		}

		// the F5 padding rule: no hello of 256 to 511 bytes
		total := 2*len(h.Ciphers) + 0x2b + len(exts) + 2
		if h.Compression && v <= VersionTLS12 {
			total += 2
		}
		if v > VersionTLS12 {
			total += 32
		}
		if !extra[0x0015] {
			switch {
			case total >= 256 && total <= 511:
				n := 1 // the final extension can't be empty
				if total < 508 {
					n = 508 - total
				}
				exts = append(exts, extension(0x0015, make([]byte, n))...)
			case total%256 == 10 || total%256 == 14:
				exts = append(exts, extension(0x0015, []byte{0})...)
			}
		}
	}

	legacy := v
	if legacy > VersionTLS12 {
		legacy = VersionTLS12
	}
	body := []byte{0x03, legacy}
	body = append(body, helloRandom...)
	if v > VersionTLS12 {
		body = append(append(body, byte(len(helloSessionID))), helloSessionID...)
	} else {
		body = append(body, 0)
	}
	body = append(body, list16(h.Ciphers)...)
	if h.Compression && v <= VersionTLS12 {
		body = append(body, 0x03, 0x01, 0x40, 0x00) // DEFLATE, LZS, NULL
	} else {
		body = append(body, 0x01, 0x00)
	}
	if v != VersionSSL3 {
		body = append(append(body, u16(len(exts))...), exts...)
	}
	msg := append([]byte{0x01, 0, byte(len(body) >> 8), byte(len(body))}, body...)
	recVersion := byte(0x01)
	if v == VersionSSL3 {
		recVersion = 0x00
	}
	return append([]byte{0x16, 0x03, recVersion, byte(len(msg) >> 8), byte(len(msg))}, msg...)
}

// keyShares is generate_key_share_extension's list: the first group always (if it has a key share), the
// others only up to group 256, at most two. only, if set, replaces the list with that one group.
func keyShares(groups []uint16, only []uint16) []byte {
	if only != nil {
		groups = only
	}
	return keySharesSkip(groups, nil)
}

// keySharesSkip is keyShares without the groups in skip, but for the first.
func keySharesSkip(groups []uint16, skip map[uint16]bool) []byte {
	shares := keyShareTable()
	var list []byte
	n := 0
	for i, g := range groups {
		if i > 0 && (g > 256 || skip[g]) {
			continue
		}
		if ks, ok := shares[g]; ok {
			list = append(list, ks...)
			if n++; n >= 2 {
				break
			}
		}
	}
	if list == nil {
		return nil
	}
	return append(u16(len(list)), list...)
}

func findExtension(b []byte, typ uint16) []byte {
	for len(b) >= 4 {
		t := binary.BigEndian.Uint16(b)
		n := int(binary.BigEndian.Uint16(b[2:]))
		if len(b) < 4+n {
			return nil
		}
		if t == typ {
			return b[4 : 4+n]
		}
		b = b[4+n:]
	}
	return nil
}

var (
	sharesOnce sync.Once
	shares     map[uint16][]byte
)

// keyShareTable is TLS13_PUBLIC_KEY_SHARES from etc/tls_data.txt: group -> KeyShareEntry.
func keyShareTable() map[uint16][]byte {
	sharesOnce.Do(func() {
		shares = map[uint16][]byte{}
		data := string(upstream.MustRead("tls_data.txt"))
		start := strings.Index(data, "TLS13_PUBLIC_KEY_SHARES=(")
		if start < 0 {
			panic("no TLS13_PUBLIC_KEY_SHARES in tls_data.txt")
		}
		data = data[start:]
		data = data[:strings.Index(data, "\n)")]
		for _, m := range regexp.MustCompile(`\[0x([0-9a-fA-F]+)\]="([^"]*)"`).FindAllStringSubmatch(data, -1) {
			g, _ := strconv.ParseUint(m[1], 16, 16)
			var entry []byte
			for _, h := range regexp.MustCompile(`[0-9a-fA-F]{2}`).FindAllString(m[2], -1) {
				b, _ := strconv.ParseUint(h, 16, 8)
				entry = append(entry, byte(b))
			}
			if len(entry) > 4 {
				shares[uint16(g)] = entry
			}
		}
	})
	return shares
}

// secondHello is modify_clienthello after a HelloRetryRequest: the first hello with record version 0303,
// the key share replaced by one for group, and the cookie (a whole extension) appended.
func secondHello(first []byte, group uint16, cookie []byte) ([]byte, error) {
	ks := keyShares(nil, []uint16{group})
	if ks == nil {
		return nil, fmt.Errorf("no key share for group %#04x", group)
	}
	if len(first) < 5+4+2+32+1 {
		return nil, fmt.Errorf("short hello")
	}
	body := first[9:]
	p := 2 + 32
	p += 1 + int(body[p])
	p += 2 + int(binary.BigEndian.Uint16(body[p:]))
	p += 1 + int(body[p])
	head := body[:p]
	exts := body[p+2:]
	var out []byte
	for len(exts) >= 4 {
		t := binary.BigEndian.Uint16(exts)
		n := int(binary.BigEndian.Uint16(exts[2:]))
		if t == 0x0033 {
			out = append(out, extension(0x0033, ks)...)
		} else {
			out = append(out, exts[:4+n]...)
		}
		exts = exts[4+n:]
	}
	out = append(out, cookie...)
	nb := append(append(append([]byte{}, head...), u16(len(out))...), out...)
	msg := append([]byte{0x01, 0, byte(len(nb) >> 8), byte(len(nb))}, nb...)
	return append([]byte{0x16, 0x03, 0x03, byte(len(msg) >> 8), byte(len(msg))}, msg...), nil
}

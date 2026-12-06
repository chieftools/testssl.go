package probe

import (
	_ "embed"
	"strconv"
	"strings"
	"sync"
)

// testssl.sh offers the cipher suites its OpenSSL supports with `openssl s_client`, and only the others
// with its own hello (ciphers_by_strength, cipher_pref_check). The two hellos offer different groups, so a
// server can pick a different key exchange for each, and the report shows what the hello that found the
// suite got. OpenSSLHello reproduces the hellos of the OpenSSL in the testssl.sh image Cert Chief runs.

//go:embed openssl-3.5.9-ciphers.txt
var opensslCiphersTxt string

var (
	osslOnce      sync.Once
	osslSupported map[uint16]bool
)

// OpenSSLSupports reports whether testssl.sh's OpenSSL offers the cipher suite.
func OpenSSLSupports(code uint16) bool {
	osslOnce.Do(func() {
		osslSupported = map[uint16]bool{}
		for _, line := range strings.Split(opensslCiphersTxt, "\n") {
			f := strings.Fields(line)
			if len(f) < 2 || strings.HasPrefix(f[0], "#") || len(f[0]) != 9 {
				continue
			}
			hi, err1 := strconv.ParseUint(f[0][2:4], 16, 8)
			lo, err2 := strconv.ParseUint(f[0][7:9], 16, 8)
			if err1 == nil && err2 == nil {
				osslSupported[uint16(hi)<<8|uint16(lo)] = true
			}
		}
	})
	return osslSupported[code]
}

var (
	// signature algorithms of s_client -tls1_2 and -tls1_3
	osslSigAlgsTLS12 = []uint16{0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x0809, 0x080a, 0x080b, 0x0804, 0x0805,
		0x0806, 0x0401, 0x0501, 0x0601, 0x0303, 0x0203, 0x0301, 0x0201, 0x0302, 0x0202, 0x0402, 0x0502, 0x0602}
	osslSigAlgsTLS13 = []uint16{0x0905, 0x0906, 0x0904, 0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x081a, 0x081b,
		0x081c, 0x0809, 0x080a, 0x080b, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601}
	osslGroupsTLS12 = []uint16{0x1d, 0x17, 0x1e, 0x18, 0x19}
	osslGroupsTLS13 = []uint16{0x11ec, 0x1d, 0x17, 0x1e, 0x18, 0x19, 0x100, 0x101}
)

// OpenSSLHello is the ClientHello of `openssl s_client -tls1|-tls1_1|-tls1_2|-tls1_3 -cipher|-ciphersuites
// <Ciphers> -servername <SNI>` of OpenSSL 3.5.9, as testssl.sh runs it (@SECLEVEL=0, -no_comp).
type OpenSSLHello struct {
	// Version is VersionTLS10 to VersionTLS13: the only protocol enabled.
	Version byte
	// Ciphers in the order given to -cipher (or -ciphersuites), without SCSV.
	Ciphers []uint16
	SNI     string
}

// Record returns the hello in a handshake record.
func (h OpenSSLHello) Record() []byte {
	v := h.Version
	suites := append([]uint16{}, h.Ciphers...)
	ecc := v == VersionTLS13
	for _, c := range h.Ciphers {
		if isECC(c) {
			ecc = true
		}
	}
	// TLS 1.0 enabled: the SCSV; TLS 1.1 or 1.2: an empty renegotiation_info; TLS 1.3 only: neither
	if v == VersionTLS10 {
		suites = append(suites, SCSVRenegotiation)
	}
	var exts []byte
	if v == VersionTLS11 || v == VersionTLS12 {
		exts = append(exts, extension(0xff01, []byte{0})...)
	}
	if h.SNI != "" {
		name := []byte(h.SNI)
		exts = append(exts, extension(0x0000, append(append(u16(len(name)+3), 0, byte(len(name)>>8), byte(len(name))), name...))...)
	}
	if ecc {
		exts = append(exts, extension(0x000b, []byte{0x03, 0x00, 0x01, 0x02})...)
		if v == VersionTLS13 {
			exts = append(exts, extension(0x000a, list16(osslGroupsTLS13))...)
		} else {
			exts = append(exts, extension(0x000a, list16(osslGroupsTLS12))...)
		}
	}
	exts = append(exts, extension(0x0023, nil)...) // session_ticket
	exts = append(exts, extension(0x0016, nil)...) // encrypt_then_mac
	exts = append(exts, extension(0x0017, nil)...) // extended_master_secret
	switch v {
	case VersionTLS12:
		exts = append(exts, extension(0x000d, list16(osslSigAlgsTLS12))...)
	case VersionTLS13:
		exts = append(exts, extension(0x000d, list16(osslSigAlgsTLS13))...)
		exts = append(exts, extension(0x002b, []byte{0x02, 0x03, 0x04})...)
		exts = append(exts, extension(0x002d, []byte{0x01, 0x01})...)
		exts = append(exts, extension(0x0033, keyShares([]uint16{0x11ec, 0x1d}, nil))...)
	}

	legacy := v
	if legacy > VersionTLS12 {
		legacy = VersionTLS12
	}
	body := append([]byte{0x03, legacy}, helloRandom...)
	if v == VersionTLS13 {
		body = append(append(body, byte(len(helloSessionID))), helloSessionID...)
	} else {
		body = append(body, 0)
	}
	body = append(body, list16(suites)...)
	body = append(body, 0x01, 0x00)
	body = append(append(body, u16(len(exts))...), exts...)
	msg := append([]byte{0x01, 0, byte(len(body) >> 8), byte(len(body))}, body...)
	return append([]byte{0x16, 0x03, 0x01, byte(len(msg) >> 8), byte(len(msg))}, msg...)
}

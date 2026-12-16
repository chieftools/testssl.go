// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

// Package ossl describes the OpenSSL builds testssl.sh runs with, as far as its results depend on them.
//
// testssl.sh does much of its work with `openssl s_client`, and checks at startup what its OpenSSL can do
// (find_openssl_binary: the HAS_* flags). The testssl.sh image Cert Chief runs bundles two: on x86_64,
// testssl.sh picks its own OpenSSL 1.0.2-bad (bin/openssl.Linux.x86_64), which still has SSLv2, SSLv3 and
// the weak ciphers but no TLS 1.3; the image's OpenSSL 3.5 is OPENSSL2, which testssl.sh switches to for a
// server that only speaks TLS 1.3, and uses for the early data test. On other machines (arm64) there is no
// bundled binary, and testssl.sh runs the 3.5 one throughout.
package ossl

import (
	_ "embed"
	"strconv"
	"strings"
	"sync"
)

// Build is one OpenSSL: what testssl.sh's report says about it, its HAS_* flags and what it supports.
type Build struct {
	// Name is the short name: "1.0.2-bad" or "3.5.9".
	Name string
	// Version and Path are the report's "openssl" and the binary's path in the image.
	Version, Path string
	// NrCiphers is OPENSSL_NR_CIPHERS, the "[~N ciphers]" of testssl.sh's banner.
	NrCiphers int

	// The HAS_* flags testssl.sh's results depend on.
	SSL2, SSL3, TLS13 bool
	X25519, X448      bool // pkey can derive with these, so TLS 1.3 handshakes using them can be decrypted
	SecLevel          bool // -cipher takes @SECLEVEL=0
	Ciphersuites      bool // -ciphersuites, for the TLS 1.3 suites
	Comp              bool // -comp
	Sigalgs           bool // -sigalgs
	EnablePHA         bool
	PkeyutlDecap      bool // ML-KEM decapsulation
	Zlib              bool // `openssl zlib`, so run_crime uses s_client rather than its own hello
	// CiphersS: `openssl ciphers` takes -s (OSSL_CIPHERS_S), so TLS_CIPHER_OSSL_SUPPORTED leaves out the
	// suites s_client doesn't send without a PSK callback or SRP user: all PSK key exchanges and SRP.
	CiphersS bool

	// Curves is OSSL_SUPPORTED_CURVES, the groups s_client -curves accepts, in testssl.sh's order.
	Curves []string

	// DefaultCiphers is what s_client offers without -cipher (1.0.2-bad: its DEFAULT list), without SCSV.
	DefaultCiphers []uint16

	ciphersTxt string
	once       sync.Once
	ciphers    map[uint16]suite
	curves     map[string]bool
}

// suite is a line of `openssl ciphers -V`: the protocol column and the key exchange and authentication.
type suite struct{ proto, kx, au string }

//go:embed ciphers-1.0.2-bad.txt
var ciphers102 string

//go:embed ciphers-3.5.9.txt
var ciphers359 string

var (
	// Bad102 is the OpenSSL testssl.sh bundles for x86_64, which Cert Chief's workers run.
	Bad102 = &Build{
		Name:      "1.0.2-bad",
		Version:   "OpenSSL 1.0.2-bad from Fri Mar 28 16:54:51 2025",
		Path:      "/home/testssl/bin/openssl.Linux.x86_64",
		NrCiphers: 179,
		SSL2:      true, SSL3: true, Zlib: true,
		Curves: strings.Fields(`sect163k1 sect163r1 sect163r2 sect193r1 sect193r2 sect233k1 sect233r1 sect239k1
			sect283k1 sect283r1 sect409k1 sect409r1 sect571k1 sect571r1 secp160k1 secp160r1 secp160r2 secp192k1
			prime192v1 secp224k1 secp224r1 secp256k1 prime256v1 secp384r1 secp521r1 brainpoolP256r1 brainpoolP384r1
			brainpoolP512r1`),
		DefaultCiphers: []uint16{
			0xcc14, 0xcc13, 0xcc15, 0xc030, 0xc02c, 0xc028, 0xc024, 0xc014, 0xc00a, 0x00a5, 0x00a3, 0x00a1, 0x009f,
			0x006b, 0x006a, 0x0069, 0x0068, 0x0039, 0x0038, 0x0037, 0x0036, 0xc077, 0xc073, 0x00c4, 0x00c3, 0x00c2,
			0x00c1, 0x0088, 0x0087, 0x0086, 0x0085, 0xc032, 0xc02e, 0xc02a, 0xc026, 0xc00f, 0xc005, 0xc079, 0xc075,
			0x009d, 0x003d, 0x0035, 0x00c0, 0x0084, 0x0095, 0xc02f, 0xc02b, 0xc027, 0xc023, 0xc013, 0xc009, 0x00a4,
			0x00a2, 0x00a0, 0x009e, 0x0067, 0x0040, 0x003f, 0x003e, 0x0033, 0x0032, 0x0031, 0x0030, 0xc076, 0xc072,
			0x00be, 0x00bd, 0x00bc, 0x00bb, 0x009a, 0x0099, 0x0098, 0x0097, 0x0045, 0x0044, 0x0043, 0x0042, 0xc031,
			0xc02d, 0xc029, 0xc025, 0xc00e, 0xc004, 0xc078, 0xc074, 0x009c, 0x003c, 0x002f, 0x00ba, 0x0096, 0x0041,
			0x0007, 0x0094, 0xc011, 0xc007, 0x0066, 0xc00c, 0xc002, 0x0005, 0x0004, 0x0092, 0xc012, 0xc008, 0x0016,
			0x0013, 0x0010, 0x000d, 0xc00d, 0xc003, 0x000a, 0x0093},
		ciphersTxt: ciphers102,
	}
	// OpenSSL35 is the image's own OpenSSL: OPENSSL2 next to Bad102, and the only one on other machines.
	OpenSSL35 = &Build{
		Name:      "3.5.9",
		Version:   "OpenSSL 3.5.9 from Wed Sep 30 07:09:33 2026",
		Path:      "/usr/bin/openssl",
		NrCiphers: 96,
		TLS13:     true, X25519: true, X448: true, SecLevel: true, Ciphersuites: true, Comp: true,
		Sigalgs: true, EnablePHA: true, PkeyutlDecap: true, CiphersS: true,
		Curves: strings.Fields(`sect163r1 sect193r1 sect193r2 sect239k1 secp160k1 secp160r1 secp160r2
			secp192k1 prime192v1 secp224k1 secp224r1 secp256k1 prime256v1 secp384r1 secp521r1 brainpoolP256r1
			brainpoolP384r1 brainpoolP512r1 X25519 X448 brainpoolP256r1tls13 brainpoolP384r1tls13
			brainpoolP512r1tls13 ffdhe2048 ffdhe3072 ffdhe4096 ffdhe6144 ffdhe8192 MLKEM512 MLKEM768 MLKEM1024
			SecP256r1MLKEM768 X25519MLKEM768 SecP384r1MLKEM1024`),
		ciphersTxt: ciphers359,
	}
)

// Default is the build Cert Chief's testssl.sh starts with.
var Default = Bad102

// ByName returns the build with that Name, or nil.
func ByName(name string) *Build {
	for _, b := range []*Build{Bad102, OpenSSL35} {
		if b.Name == name {
			return b
		}
	}
	return nil
}

// ByVersion returns the build a report's "openssl" names, or nil.
func ByVersion(version string) *Build {
	switch {
	case strings.HasPrefix(version, "OpenSSL 1.0.2-bad"):
		return Bad102
	case strings.HasPrefix(version, "OpenSSL 3."):
		return OpenSSL35
	}
	return nil
}

// Or returns b, or Default when b is nil.
func (b *Build) Or() *Build {
	if b == nil {
		return Default
	}
	return b
}

func (b *Build) load() {
	b.once.Do(func() {
		b.ciphers = map[uint16]suite{}
		for _, line := range strings.Split(b.ciphersTxt, "\n") {
			f := strings.Fields(line)
			if len(f) < 6 || strings.HasPrefix(f[0], "#") || len(f[0]) != 9 {
				continue // comments, and SSLv2's 3-byte codes
			}
			hi, err1 := strconv.ParseUint(f[0][2:4], 16, 8)
			lo, err2 := strconv.ParseUint(f[0][7:9], 16, 8)
			if err1 == nil && err2 == nil {
				b.ciphers[uint16(hi)<<8|uint16(lo)] = suite{proto: f[3], kx: strings.TrimPrefix(f[4], "Kx="),
					au: strings.TrimPrefix(f[5], "Au=")}
			}
		}
		b.curves = map[string]bool{}
		for _, c := range b.Curves {
			b.curves[c] = true
		}
	})
}

// Supports reports whether the build has the cipher suite (TLS_CIPHER_OSSL_SUPPORTED), so testssl.sh
// offers it with s_client rather than with its own hello. With -s (3.5.9) that leaves out the PSK and SRP
// suites; 1.0.2-bad lists them, though its s_client sends only some (Offers).
func (b *Build) Supports(code uint16) bool {
	b.load()
	c, ok := b.ciphers[code]
	return ok && !(b.CiphersS && c.pskOrSRP())
}

// pskOrSRP: a suite OpenSSL 3 leaves out of a ClientHello without a PSK callback or SRP user.
func (c suite) pskOrSRP() bool { return strings.HasSuffix(c.kx, "PSK") || c.kx == "SRP" }

// Offers reports whether s_client puts the suite in its hello when -cipher names it: s_client of 1.0.2 has
// no PSK or SRP callbacks, so it leaves out the PSK and SRP suites (not RSA-PSK), and below TLS 1.2 (max:
// the highest protocol enabled, 0x0300 to 0x0304) the TLS 1.2 suites.
func (b *Build) Offers(code uint16, max uint16) bool {
	b.load()
	c, ok := b.ciphers[code]
	// 1.0.2 leaves out plain PSK and SRP (it keeps RSA-PSK), OpenSSL 3 every PSK key exchange and SRP
	if !ok || c.kx == "PSK" || c.kx == "SRP" || b.CiphersS && c.pskOrSRP() {
		return false
	}
	return max >= 0x0303 || c.proto != "TLSv1.2" && c.proto != "TLSv1.3"
}

// ECC reports whether the suite uses elliptic curves (ECDH key exchange or ECDSA), so that s_client of
// 1.0.2 sends the elliptic curve extensions if it is in the -cipher list.
func (b *Build) ECC(code uint16) bool {
	b.load()
	c := b.ciphers[code]
	return strings.HasPrefix(c.kx, "ECDH") || c.au == "ECDSA"
}

// TLS13Build is the OpenSSL testssl.sh uses for s_client with TLS 1.3: this one, or else OPENSSL2, the
// image's 3.5.9 (HAS2_TLS13), as sub_early_data does.
func (b *Build) TLS13Build() *Build {
	if b.Or().TLS13 {
		return b.Or()
	}
	return OpenSSL35
}

// MLKEM reports whether OSSL_SUPPORTED_CURVES has ML-KEM groups.
func (b *Build) MLKEM() bool {
	for _, c := range b.Curves {
		if strings.Contains(c, "MLKEM") {
			return true
		}
	}
	return false
}

// Derives reports whether testssl.sh can derive the TLS 1.3 handshake secret for a group with this OpenSSL
// (pkeyutl -derive or -decap in parse_tls_serverhello), so decrypt the server's reply to its own hello.
func (b *Build) Derives(group uint16) bool {
	decap := b.PkeyutlDecap && b.MLKEM()
	switch group {
	case 0x1d:
		return b.X25519
	case 0x1e:
		return b.X448
	case 0x200, 0x201, 0x202, 0x11e9, 0x11eb, 0x11ed:
		return decap
	case 0x11ea, 0x11ec:
		return decap && b.X25519
	case 0x11ef:
		return decap && b.X448
	}
	return true
}

// HasCurve reports whether the curve, an OpenSSL name, is in OSSL_SUPPORTED_CURVES.
func (b *Build) HasCurve(name string) bool {
	b.load()
	return b.curves[name]
}

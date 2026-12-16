// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package ossl

import "testing"

func TestBuilds(t *testing.T) {
	if Default != Bad102 || (*Build)(nil).Or() != Bad102 {
		t.Error("the default build isn't 1.0.2-bad")
	}
	if ByName("3.5.9") != OpenSSL35 || ByName("1.0.2-bad") != Bad102 || ByName("x") != nil {
		t.Error("ByName")
	}
	if ByVersion("OpenSSL 1.0.2-bad from Fri Mar 28 16:54:51 2025") != Bad102 ||
		ByVersion("OpenSSL 3.5.9 from Wed Sep 30 07:09:33 2026") != OpenSSL35 {
		t.Error("ByVersion")
	}
	// sub_early_data falls back to OPENSSL2 for TLS 1.3
	if Bad102.TLS13Build() != OpenSSL35 || OpenSSL35.TLS13Build() != OpenSSL35 {
		t.Error("TLS13Build")
	}
}

// Derives is what parse_tls_serverhello can derive a TLS 1.3 key for: pkeyutl -derive, and -decap for ML-KEM.
func TestDerives(t *testing.T) {
	for _, tc := range []struct {
		group     uint16
		bad, open bool
	}{
		{0x17, true, true}, {0x18, true, true}, {0x100, true, true},
		{0x1d, false, true}, {0x1e, false, true},
		{0x11ec, false, true}, {0x11eb, false, true}, {0x11ef, false, true}, {0x201, false, true},
	} {
		if Bad102.Derives(tc.group) != tc.bad || OpenSSL35.Derives(tc.group) != tc.open {
			t.Errorf("%#x: 1.0.2 %v 3.5.9 %v", tc.group, Bad102.Derives(tc.group), OpenSSL35.Derives(tc.group))
		}
	}
}

// Offers is s_client's filter of a -cipher list: no PSK or SRP key exchange, TLS 1.2 suites only up to TLS 1.2.
func TestOffers(t *testing.T) {
	for _, tc := range []struct {
		code uint16
		max  uint16
		want bool
	}{
		{0xc030, 0x0303, true}, {0xc030, 0x0302, false}, {0xc014, 0x0301, true},
		{0x00ae, 0x0303, false}, // PSK-AES128-CBC-SHA256
		{0xc01d, 0x0303, false}, // SRP-AES-128-CBC-SHA
		{0x0094, 0x0301, true},  // RSA-PSK-AES128-CBC-SHA
		{0xcca8, 0x0303, false}, // RFC ChaCha20: 1.0.2-bad has only the old draft codes
		{0xcc13, 0x0303, true},
	} {
		if got := Bad102.Offers(tc.code, tc.max); got != tc.want {
			t.Errorf("%#04x up to %#04x: %v", tc.code, tc.max, got)
		}
	}
}

// TestSupports35 checks 3.5.9 against its s_client: `s_client -tls1_2 -cipher` with all of
// TLS_CIPHER_OSSL_SUPPORTED (`openssl ciphers -s`) sent 89 suites, no PSK key exchange and no SRP.
func TestSupports35(t *testing.T) {
	OpenSSL35.load()
	n := 0
	for code, c := range OpenSSL35.ciphers {
		if c.proto != "TLSv1.3" && OpenSSL35.Supports(code) {
			n++
			if !OpenSSL35.Offers(code, 0x0303) {
				t.Errorf("%#04x is supported but not offered", code)
			}
		}
	}
	if n != 89 {
		t.Errorf("%d TLS 1.2 suites supported, want 89", n)
	}
	for _, code := range []uint16{0x0094, 0xc035, 0x00ae, 0xc01d} { // RSA-PSK, ECDHE-PSK, PSK, SRP
		if OpenSSL35.Supports(code) || OpenSSL35.Offers(code, 0x0303) {
			t.Errorf("%#04x: supported or offered", code)
		}
	}
	if !Bad102.Supports(0x008c) || !Bad102.Supports(0xc01d) { // PSK-AES128-CBC-SHA, SRP-AES-128-CBC-SHA
		t.Error("1.0.2-bad has no -s: its TLS_CIPHER_OSSL_SUPPORTED lists PSK and SRP")
	}
}

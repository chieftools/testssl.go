// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package ciphers

import "testing"

func TestByCode(t *testing.T) {
	tests := []struct {
		code, openssl, enc string
		bits               int
		export, noEnc      bool
	}{
		{"xc02f", "ECDHE-RSA-AES128-GCM-SHA256", "AESGCM(128)", 128, false, false},
		{"x0a", "DES-CBC3-SHA", "3DES(168)", 168, false, false},
		{"x1302", "TLS_AES_256_GCM_SHA384", "AESGCM(256)", 256, false, false},
		{"x63", "EXP1024-DHE-DSS-DES-CBC-SHA", "DES(56)", 56, true, false},
		{"x0700c0", "DES-CBC3-MD5", "3DES(168)", 168, false, false},
		{"x02", "NULL-SHA", "None", 0, false, true},
	}
	for _, tt := range tests {
		c, ok := ByCode(tt.code)
		if !ok {
			t.Errorf("%s: not found", tt.code)
			continue
		}
		if c.OpenSSL != tt.openssl || c.Enc != tt.enc || c.Bits != tt.bits || c.Export != tt.export || c.NoEnc != tt.noEnc {
			t.Errorf("%s: got %+v", tt.code, *c)
		}
	}
	if n := len(All()); n < 370 {
		t.Errorf("only %d ciphers parsed", n)
	}
}

func TestCodeOf(t *testing.T) {
	for in, want := range map[string]string{"\x00\x0a": "0a", "\xc0\x2f": "c02f", "\x13\x01": "1301", "\x07\x00\xc0": "0700c0"} {
		if got := CodeOf([]byte(in)); got != want {
			t.Errorf("CodeOf(%x) = %s, want %s", in, got, want)
		}
	}
}

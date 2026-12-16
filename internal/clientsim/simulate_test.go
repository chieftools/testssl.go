// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package clientsim

import "testing"

func TestFinding(t *testing.T) {
	for _, tc := range []struct {
		a    Answer
		want string
	}{
		{Answer{}, "No connection"},
		{Answer{Connects: true, Version: 0x0304, Cipher: "1301", Kx: Kx{Kind: "ECDH", Bits: 253, Group: "X25519"}},
			"TLSv1.3 TLS_AES_128_GCM_SHA256      253 bit ECDH (X25519)"},
		{Answer{Connects: true, Version: 0x0304, Cipher: "1302", Kx: Kx{Kind: "KEM", Group: "X25519MLKEM768"}},
			"TLSv1.3 TLS_AES_256_GCM_SHA384      X25519MLKEM768"},
		{Answer{Connects: true, Version: 0x0303, Cipher: "9f", Kx: Kx{Kind: "DH", Bits: 2048, Group: "ffdhe2048"}},
			"TLSv1.2 DHE-RSA-AES256-GCM-SHA384      2048 bit DH  (ffdhe2048)"},
		// fileout strips the spaces printf leaves after DH parameters of no RFC 7919 group
		{Answer{Connects: true, Version: 0x0303, Cipher: "9f", Kx: Kx{Kind: "DH", Bits: 4096}},
			"TLSv1.2 DHE-RSA-AES256-GCM-SHA384      4096 bit DH"},
		{Answer{Connects: true, Version: 0x0303, Cipher: "3c"}, "TLSv1.2 AES128-SHA256      no FS"},
		{Answer{Connects: true, Version: 0x0300, Cipher: "0a"}, "SSLv3   DES-CBC3-SHA      no FS"},
		{Answer{Connects: true, Version: 0x0301, Cipher: "c014", Kx: Kx{Kind: "ECDH", Bits: 570, Group: "B-571"}},
			"TLSv1.0 ECDHE-RSA-AES256-SHA      570 bit ECDH (B-571)"},
	} {
		got := Finding(tc.a)
		if got != tc.want {
			t.Errorf("Finding(%+v) = %q, want %q", tc.a, got, tc.want)
		}
		back, ok := ParseFinding(got)
		if !ok || back != tc.a {
			t.Errorf("ParseFinding(%q) = %+v, %v, want %+v", got, back, ok, tc.a)
		}
	}
}

func TestKxOf(t *testing.T) {
	for _, tc := range []struct {
		version, group uint16
		want           Kx
		ok             bool
	}{
		{0x0304, 0x001d, Kx{Kind: "ECDH", Bits: 253, Group: "X25519"}, true},
		{0x0303, 0x0017, Kx{Kind: "ECDH", Bits: 256, Group: "P-256"}, true},
		{0x0304, 0x0100, Kx{Kind: "DH", Bits: 2048, Group: "ffdhe2048"}, true},
		{0x0304, 0x11ec, Kx{Kind: "KEM", Group: "X25519MLKEM768"}, true},
		{0x0303, 0x000e, Kx{Kind: "ECDH", Bits: 570, Group: "B-571"}, true},
		// testssl.sh's TLS 1.3 table leaves out secp256k1, its TLS 1.2 table the brainpool tls13 curves
		{0x0304, 0x0016, Kx{}, false},
		{0x0303, 0x001f, Kx{}, false},
	} {
		got, ok := KxOf(tc.version, tc.group)
		if got != tc.want || ok != tc.ok {
			t.Errorf("KxOf(%04x, %04x) = %+v, %v, want %+v, %v", tc.version, tc.group, got, ok, tc.want, tc.ok)
		}
	}
}

func TestLearner(t *testing.T) {
	var none *learner
	if _, ok := none.predict([]string{"X25519"}); ok {
		t.Error("nil learner predicted")
	}
	l := &learner{}
	// nothing observed: only a single group is certain
	if g, ok := l.predict([]string{"X25519"}); !ok || g != "X25519" {
		t.Errorf("single group: %q %v", g, ok)
	}
	if _, ok := l.predict([]string{"X25519", "prime256v1"}); ok {
		t.Error("predicted without observations")
	}
	// the server took P-384 over the client's first group: it ranks the groups itself
	l.observe([]string{"prime256v1", "secp384r1"}, "secp384r1")
	if g, ok := l.predict([]string{"prime256v1", "secp384r1", "secp521r1"}); ok {
		t.Errorf("predicted %q without knowing P-521's rank", g)
	}
	if g, ok := l.predict([]string{"secp384r1", "prime256v1"}); !ok || g != "secp384r1" {
		t.Errorf("ranked: %q %v", g, ok)
	}
	l.observe([]string{"X25519", "secp384r1"}, "X25519")
	if g, ok := l.predict([]string{"prime256v1", "X25519"}); !ok || g != "X25519" {
		t.Errorf("transitive: %q %v", g, ok)
	}
	// a cycle: no ranking explains it, and the client's first wasn't always taken either
	l.observe([]string{"prime256v1", "X25519"}, "prime256v1")
	if g, ok := l.predict([]string{"secp384r1", "prime256v1"}); ok {
		t.Errorf("predicted %q despite a cycle", g)
	}

	c := &learner{}
	c.observe([]string{"X25519", "prime256v1"}, "X25519")
	c.observe([]string{"prime256v1", "X25519"}, "prime256v1")
	if g, ok := c.predict([]string{"secp384r1", "X25519"}); !ok || g != "secp384r1" {
		t.Errorf("client's first: %q %v", g, ok)
	}
	// a HelloRetryRequest for a group not offered: no more predictions
	c.observe([]string{"X25519"}, "secp384r1")
	if _, ok := c.predict([]string{"X25519"}); ok {
		t.Error("predicted after a HelloRetryRequest")
	}
}

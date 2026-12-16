// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package clientsim

import "testing"

func TestClients(t *testing.T) {
	if n := len(All()); n != 177 {
		t.Errorf("%d clients, want 177", n)
	}
	if n := len(Current()); n != 33 {
		t.Errorf("%d current clients, want 33", n)
	}
	for _, c := range All() {
		if c.Short == "chrome_101_win10" {
			if c.Highest != 0x0304 || c.Lowest != 0x0303 || len(c.CipherSuites) != 3 || c.Curves[0] != "X25519" || !c.RequiresSHA2 {
				t.Errorf("chrome_101_win10 parsed wrong: %+v", c)
			}
			return
		}
	}
	t.Error("chrome_101_win10 not found")
}

func TestParseHellos(t *testing.T) {
	for _, c := range Current() {
		h, err := ParseHello(c.HandshakeHex)
		if err != nil {
			t.Errorf("%s: %v", c.Short, err)
			continue
		}
		if len(h.Ciphers) == 0 {
			t.Errorf("%s: no ciphers", c.Short)
		}
		if h.Highest() != c.Highest {
			t.Errorf("%s: highest %04x, file says %04x", c.Short, h.Highest(), c.Highest)
		}
	}
}

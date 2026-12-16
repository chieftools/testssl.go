// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package cipherlists

import (
	"testing"

	"github.com/chieftools/testssl.go/internal/model"
)

func server(offered []model.Protocol, ciphers ...model.OfferedCipher) *model.Server {
	s := &model.Server{Protocols: map[model.Protocol]model.Offer{}, Ciphers: ciphers}
	for _, p := range model.Protocols {
		s.Protocols[p] = model.NotOffered
	}
	for _, p := range offered {
		s.Protocols[p] = model.Offered
	}
	return s
}

func c(p model.Protocol, code string) model.OfferedCipher {
	return model.OfferedCipher{Protocol: p, Code: code}
}

func check(t *testing.T, s *model.Server, want map[string]string) {
	t.Helper()
	got := map[string]string{}
	for _, f := range Findings(s) {
		got[f.ID] = f.Severity + " " + f.Finding
	}
	if len(got) != 8 {
		t.Errorf("%d findings, want 8", len(got))
	}
	for id, w := range want {
		if got["cipherlist_"+id] != w {
			t.Errorf("%s: got %q, want %q", id, got["cipherlist_"+id], w)
		}
	}
}

func TestModern(t *testing.T) {
	s := server([]model.Protocol{model.TLS12, model.TLS13},
		c(model.TLS12, "c02f"), c(model.TLS12, "c030"), c(model.TLS13, "1301"))
	check(t, s, map[string]string{
		"NULL": "OK not offered", "aNULL": "OK not offered", "EXPORT": "OK not offered", "LOW": "OK not offered",
		"3DES_IDEA": "INFO not offered", "OBSOLETED": "INFO not offered",
		"STRONG_NOFS": "INFO not offered", "STRONG_FS": "OK offered",
	})
}

func TestLegacy(t *testing.T) {
	s := server([]model.Protocol{model.SSLv2, model.SSLv3, model.TLS10},
		c(model.SSLv2, "0701c0"), // SSLv2 DES-CBC3-SHA: 3DES only through the SSLv2 list (DES-CBC3-MD5 is LOW)
		c(model.SSLv3, "05"),     // RC4-SHA
		c(model.TLS10, "2f"),     // AES128-SHA
		c(model.TLS10, "03"),     // EXP-RC4-MD5
	)
	check(t, s, map[string]string{
		"EXPORT": "CRITICAL offered", "LOW": "HIGH offered", "3DES_IDEA": "MEDIUM offered",
		"OBSOLETED": "LOW offered", "STRONG_NOFS": "INFO not offered", "STRONG_FS": "MEDIUM not offered",
	})
	// a cipher of a protocol the server doesn't offer (stale data) doesn't count
	s.Protocols[model.SSLv2] = model.NotOffered
	check(t, s, map[string]string{"3DES_IDEA": "INFO not offered"})
}

func TestSizeLimitBug(t *testing.T) {
	// TLS_RSA_WITH_ARIA_128_CBC_SHA256 is only in the obsoleted list without the 128 cipher limit bug
	s := server([]model.Protocol{model.TLS12}, c(model.TLS12, "c064"))
	check(t, s, map[string]string{"OBSOLETED": "LOW offered"})
	s.SizeLimitBug = true
	check(t, s, map[string]string{"OBSOLETED": "INFO not offered"})
}

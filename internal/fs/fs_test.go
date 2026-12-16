// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package fs

import (
	"strings"
	"testing"

	"github.com/chieftools/testssl.go/internal/model"
)

func server(offered []model.Protocol, ciphers map[model.Protocol][]string) *model.Server {
	s := &model.Server{Protocols: map[model.Protocol]model.Offer{}}
	for _, p := range model.Protocols {
		s.Protocols[p] = model.NotOffered
	}
	for _, p := range offered {
		s.Protocols[p] = model.Offered
	}
	for _, p := range model.Protocols {
		for _, c := range ciphers[p] {
			s.Ciphers = append(s.Ciphers, model.OfferedCipher{Protocol: p, Code: c})
		}
	}
	return s
}

// check compares the findings with want, "ID": "SEVERITY text"; "-" means no such finding.
func check(t *testing.T, s *model.Server, want map[string]string) {
	t.Helper()
	got := map[string]string{}
	for _, f := range Findings(s) {
		got[f.ID] = f.Severity + " " + f.Finding
	}
	for id, w := range want {
		g, ok := got[id]
		switch {
		case w == "-" && ok:
			t.Errorf("%s: want none, got %q", id, g)
		case w != "-" && g != w:
			t.Errorf("%s: got %q, want %q", id, g, w)
		}
	}
}

func modern() *model.Server {
	s := server([]model.Protocol{model.TLS12, model.TLS13}, map[model.Protocol][]string{
		model.TLS12: {"c02b", "c02c", "cca9", "c009"}, // ECDHE-ECDSA AES-GCM, ChaCha20, AES128-SHA
		model.TLS13: {"1301", "1302", "1303"},
	})
	s.KEMs = []string{"X25519MLKEM768", "SecP256r1MLKEM768"}
	s.ECDHECurves = []string{"X25519", "secp384r1", "prime256v1"}
	s.SigAlgsTLS12 = []string{"ECDSA+SHA256", "ECDSA+SHA384", "ECDSA+SHA1"}
	s.SigAlgsTLS13 = []string{"ECDSA+SHA256"}
	return s
}

func TestModern(t *testing.T) {
	check(t, modern(), map[string]string{
		"FS": "OK offered",
		// cipher-mapping.txt order, TLS 1.3 and TLS 1.2 mixed
		"FS_ciphers":        "INFO TLS_AES_256_GCM_SHA384 TLS_CHACHA20_POLY1305_SHA256 ECDHE-ECDSA-AES256-GCM-SHA384 ECDHE-ECDSA-CHACHA20-POLY1305 TLS_AES_128_GCM_SHA256 ECDHE-ECDSA-AES128-GCM-SHA256 ECDHE-ECDSA-AES128-SHA",
		"FS_KEMs":           "OK SecP256r1MLKEM768 X25519MLKEM768",
		"FS_ECDHE_curves":   "OK prime256v1 secp384r1 X25519",
		"DH_groups":         "-",
		"FS_TLS12_sig_algs": "LOW ECDSA+SHA256 ECDSA+SHA384 ECDSA+SHA1",
		"FS_TLS13_sig_algs": "INFO ECDSA+SHA256",
	})
}

func TestNoFS(t *testing.T) {
	s := server([]model.Protocol{model.TLS12}, map[model.Protocol][]string{model.TLS12: {"9c", "2f"}}) // RSA key exchange
	s.ECDHECurves = []string{"prime256v1"}                                                             // not probed without an ECDHE cipher
	check(t, s, map[string]string{
		"FS":                "MEDIUM No ciphers supporting Forward Secrecy offered",
		"FS_ciphers":        "-",
		"FS_KEMs":           "MEDIUM No KEMs offered, no PQ safe key exchange",
		"FS_ECDHE_curves":   "MEDIUM ",
		"FS_TLS12_sig_algs": "-",
	})
	if Offered(s) {
		t.Error("Offered = true")
	}
}

func TestLegacyDHE(t *testing.T) {
	// TLS 1.0 only: DHE-RSA-AES128-SHA, 3DES and RC4 (both not FS by testssl.sh's definition)
	s := server([]model.Protocol{model.TLS10}, map[model.Protocol][]string{model.TLS10: {"33", "16", "05"}})
	s.DHGroupTLS12, s.DHGroupTLS12Bits = "RFC2409/Oakley Group 2", 1024
	check(t, s, map[string]string{
		"FS":                "OK offered",
		"FS_ciphers":        "INFO DHE-RSA-AES128-SHA",
		"FS_ECDHE_curves":   "MEDIUM ",
		"DH_groups":         "MEDIUM RFC2409/Oakley Group 2",
		"FS_TLS12_sig_algs": "-", // the server doesn't speak TLS 1.2
		"FS_TLS13_sig_algs": "-",
	})
	s.DHGroupTLS12, s.DHGroupTLS12Bits = "Unknown DH group", 2048
	check(t, s, map[string]string{"DH_groups": "OK Unknown DH group (2048 bits)"})
	s.FFDHEGroups = []string{"ffdhe3072", "ffdhe2048"}
	check(t, s, map[string]string{"DH_groups": "OK ffdhe2048 ffdhe3072"})
}

func TestCurveSeverity(t *testing.T) {
	for curve, sev := range map[string]string{"sect163k1": "MEDIUM", "secp192k1": "LOW", "secp224r1": "INFO", "prime256v1": "OK"} {
		s := modern()
		s.ECDHECurves = []string{"X25519", curve}
		check(t, s, map[string]string{"FS_ECDHE_curves": sev + " " + strings.Join(inCurveOrder(s.ECDHECurves), " ")})
	}
}

func TestSigAlgSeverity(t *testing.T) {
	for list, sev := range map[string]string{
		"RSA+SHA256 RSA+SHA1": "LOW", "RSA+SHA256 RSA+MD5": "HIGH", "RSA+SHA1 RSA+MD5": "CRITICAL",
		"": "CRITICAL", "RSA-PSS-RSAE+SHA256": "INFO",
	} {
		if got := sigAlgs("x", strings.Fields(list)); got.Severity != sev || got.Finding != list {
			t.Errorf("%q: got %s %q, want %s", list, got.Severity, got.Finding, sev)
		}
	}
}

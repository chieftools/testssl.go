// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

// Package preferences derives the serverPreferences section of testssl.sh's report (run_server_preference
// with ciphers_by_strength and cipher_pref_check, in --wide mode as the JSON has it) from the model.
package preferences

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/chieftools/testssl.go/internal/ciphers"
	"github.com/chieftools/testssl.go/internal/model"
	"github.com/chieftools/testssl.go/internal/report"
)

var protoText = map[model.Protocol]string{model.SSLv2: "SSLv2", model.SSLv3: "SSLv3", model.TLS10: "TLSv1",
	model.TLS11: "TLSv1.1", model.TLS12: "TLSv1.2", model.TLS13: "TLSv1.3"}

func serverOrder(o model.CipherOrder) bool {
	return o == model.OrderServer || o == model.OrderServerChaCha
}

// Findings is the serverPreferences section.
func Findings(s *model.Server) []report.Finding {
	var out []report.Finding
	add := func(id, severity, text string) {
		out = append(out, report.Finding{ID: id, Severity: severity, Finding: text})
	}
	var lower []model.Protocol
	for _, p := range []model.Protocol{model.TLS12, model.TLS11, model.TLS10, model.SSLv3} {
		if s.Offers(p) {
			lower = append(lower, p)
		}
	}
	// default_proto is TLSv1.3 when run_server_preference's own handshake gets TLS 1.3, which a server whose
	// TLS 1.3 detection was flaky ("unexpected results") and that lists no TLS 1.3 suite doesn't do
	tls13 := s.Offers(model.TLS13) && len(s.CiphersFor(model.TLS13)) > 0
	hasTLS13Order := tls13 && serverOrder(s.Order[model.TLS13])
	hasOrder := hasTLS13Order
	if len(lower) > 0 {
		hasOrder = serverOrder(s.Order[lower[0]])
	}
	cipher2 := len(lower) > 0 // the s_client handshakes with the forward and reverse list worked
	tls13Only := s.Offers(model.TLS13) && len(lower) == 0
	level := 5 // NO_CIPHER_ORDER_LEVEL

	for _, p := range model.Protocols {
		if !s.Offers(p) {
			continue
		}
		list := s.CiphersFor(p)
		text := protoText[p]
		if p == model.SSLv2 || p != model.TLS13 && !hasOrder || p == model.TLS13 && !hasTLS13Order {
			// ciphers_by_strength: in the order of cipher-mapping.txt
			sort.SliceStable(list, func(i, j int) bool { return mappingIndex(list[i].Code) < mappingIndex(list[j].Code) })
			if cipher2 && p != model.SSLv2 && len(list) > 0 {
				r := differenceRating(list)
				level = min(level, r)
				add("cipher_order-"+p.Name(), ratingSeverity(r), "NOT a cipher order configured")
			}
			var names []string
			for _, oc := range list {
				add(cipherLine(p, oc))
				names = append(names, ossl(oc.Code))
			}
			if len(names) > 0 {
				add("supportedciphers_"+strings.ReplaceAll(text, ".", "_"), "INFO", strings.Join(names, " "))
			}
			continue
		}
		// cipher_pref_check: in the server's order
		var order []string
		for _, oc := range list {
			order = append(order, orderName(oc.Code))
		}
		if len(order) == 0 {
			continue
		}
		chacha := s.Order[p] == model.OrderServerChaCha
		if chacha {
			add("cipher_order-"+p.Name(), "OK", "server -- server prioritizes ChaCha ciphers when preferred by clients")
		} else {
			add("cipher_order-"+p.Name(), "OK", "server")
		}
		for _, oc := range list {
			add(cipherLine(p, oc))
		}
		add("cipherorder_"+strings.ReplaceAll(text, ".", "_"), "INFO", strings.Join(order, " "))
		if chachaAfterOther(order) {
			add("prioritize_chacha_"+strings.ReplaceAll(text, ".", "_"), "INFO", strconv.FormatBool(chacha))
		}
	}

	rating := ratingSeverity(level)
	switch {
	case tls13Only && !hasTLS13Order:
		add("cipher_order", rating, "not a server cipher order for TLS 1.3 configured")
	case !tls13Only && !cipher2:
		// "unable to determine", no finding
	case !hasOrder && !hasTLS13Order:
		add("cipher_order", rating, "NOT a server cipher order configured")
	case hasOrder && !hasTLS13Order && tls13:
		if level == 5 {
			add("cipher_order", "OK", "server -- TLS 1.3 client determined")
		} else {
			add("cipher_order", rating, "server -- TLS 1.3 client determined")
		}
	case !hasOrder && hasTLS13Order:
		add("cipher_order", rating, "server -- < TLS 1.3 client determined")
	case hasTLS13Order && tls13Only:
		add("cipher_order", "INFO", "server (TLS 1.3)")
	default:
		add("cipher_order", "OK", "server")
	}
	return out
}

// chachaAfterOther: a ChaCha20 suite comes after the first other suite, so cipher_pref_check tests whether
// the server prioritizes ChaCha20.
func chachaAfterOther(order []string) bool {
	for i, c := range order {
		if !strings.Contains(c, "CHACHA20") {
			for _, d := range order[i+1:] {
				if strings.Contains(d, "CHACHA20") {
					return true
				}
			}
			return false
		}
	}
	return false
}

var mapping map[string]int

func mappingIndex(code string) int {
	if mapping == nil {
		mapping = map[string]int{}
		for i, c := range ciphers.All() {
			if _, ok := mapping[c.Code]; !ok {
				mapping[c.Code] = i
			}
		}
	}
	if i, ok := mapping[code]; ok {
		return i
	}
	return len(mapping)
}

// ossl is TLS_CIPHER_OSSL_NAME, "-" when OpenSSL has no name for the suite.
func ossl(code string) string {
	if c, ok := ciphers.ByCode(code); ok {
		return c.OpenSSL
	}
	return "-"
}

// orderName is how cipher_pref_check names a suite in its order: the OpenSSL name, else the RFC name.
func orderName(code string) string {
	if c, ok := ciphers.ByCode(code); ok {
		if c.OpenSSL != "-" && c.OpenSSL != "" {
			return c.OpenSSL
		}
		return c.RFC
	}
	return code
}

// cipherLine is the cipher-<proto>_x<code> finding: "$proto_text  $(neat_list ...)".
func cipherLine(p model.Protocol, oc model.OfferedCipher) (string, string, string) {
	c, ok := ciphers.ByCode(oc.Code)
	if !ok {
		c = &ciphers.Cipher{Code: oc.Code, OpenSSL: "-", RFC: "-"}
	}
	hex := "x" + strings.ToLower(oc.Code)
	kx := oc.KxAlgo
	if oc.KxBits > 0 {
		kx += " " + strconv.Itoa(oc.KxBits)
	}
	enc := c.Enc
	strength := ""
	if i := strings.IndexByte(enc, '('); i >= 0 {
		strength = strings.TrimSuffix(enc[i+1:], ")")
		enc = enc[:i]
	} else {
		strength = enc
	}
	enc = strings.ReplaceAll(strings.ReplaceAll(enc, "POLY1305", ""), "/", "")
	if c.Export {
		strength += ",exp"
	}
	line := fmt.Sprintf(" %-7s %-33s %-10s %-12s%-8s", hex, c.OpenSSL, kx, enc, strength) + fmt.Sprintf(" %-49s", c.RFC)
	text := strings.TrimRight(protoText[p]+"  "+line, " ")
	return "cipher-" + p.Name() + "_" + hex, qualitySeverity(c.OpenSSL), text
}

// openssl2rfc is the RFC name of the first suite in cipher-mapping.txt with this OpenSSL name ("" if none).
func openssl2rfc(name string) string {
	for _, c := range ciphers.All() {
		if c.OpenSSL == name {
			return c.RFC
		}
	}
	return ""
}

// quality is get_cipher_quality: 1 (worst) to 7 (best), from an OpenSSL or RFC name.
func quality(name string) int {
	if name == "" {
		return 0
	}
	if !strings.HasPrefix(name, "TLS_") && !strings.HasPrefix(name, "SSL_") {
		if rfc := openssl2rfc(name); rfc != "" {
			name = rfc
		}
	}
	has := strings.Contains
	switch {
	case has(name, "NULL"), has(name, "EXP"), has(name, "_DES40_"), has(name, "anon"), strings.HasPrefix(name, "TLS_SHA"):
		return 1
	case has(name, "RC4"), has(name, "RC2"), strings.HasSuffix(name, "MD5"), strings.HasSuffix(name, "MD5_1"):
		return 2
	case has(name, "_DES_"):
		if has(name, "EDE3") {
			return 3
		}
		return 2
	case has(name, "CBC3"), has(name, "3DES"), has(name, "IDEA"):
		return 3
	case has(name, "CBC"), has(name, "GOST"):
		return 4
	case strings.HasPrefix(name, "TLS_RSA_"), strings.HasPrefix(name, "TLS_DH_"), strings.HasPrefix(name, "TLS_ECDH_"),
		strings.HasPrefix(name, "TLS_PSK_WITH_"):
		return 6
	case has(name, "GCM"), has(name, "CCM"), has(name, "CHACHA20"):
		return 7
	}
	return 5
}

// qualitySeverity is get_cipher_quality_severity.
func qualitySeverity(name string) string {
	switch quality(name) {
	case 1:
		return "CRITICAL"
	case 2:
		return "HIGH"
	case 3:
		return "MEDIUM"
	case 4:
		return "LOW"
	case 5:
		return "INFO"
	case 6, 7:
		return "OK"
	}
	return ""
}

// differenceRating is ciphers_by_strength's rating of a protocol without a server order, from the best and
// worst quality of its suites.
func differenceRating(list []model.OfferedCipher) int {
	worst, best := 8, 0
	for _, oc := range list {
		name := "-"
		if c, ok := ciphers.ByCode(oc.Code); ok {
			name = c.RFC
			if name == "-" {
				name = c.OpenSSL
			}
		}
		q := quality(name)
		worst, best = min(worst, q), max(best, q)
	}
	r := 5
	if worst != best {
		switch best {
		case 3, 5, 6, 7:
			r = min(worst, 5)
		case 4:
			switch worst {
			case 3:
				r = 4
			case 2:
				r = 2
			case 1:
				r = 1
			}
		case 2:
			r = 2
		}
	}
	return r
}

func ratingSeverity(r int) string {
	return [...]string{"", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}[r]
}

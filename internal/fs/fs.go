// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package fs

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/chieftools/testssl.go/internal/ciphers"
	"github.com/chieftools/testssl.go/internal/model"
	"github.com/chieftools/testssl.go/internal/report"
)

// isFS is run_fs()'s selection from cipher-mapping.txt: DHE and ECDHE suites, TLS 1.3 suites, without NULL,
// DES (3DES included), RC4 and PSK.
func isFS(c *ciphers.Cipher) bool {
	tls13 := len(c.Bytes) == 2 && (c.Bytes[0] == 0x13 || c.Bytes[0] == 0x00 && (c.Bytes[1] == 0xc6 || c.Bytes[1] == 0xc7))
	if !strings.HasPrefix(c.RFC, "TLS_DHE_") && !strings.HasPrefix(c.RFC, "TLS_ECDHE_") && !tls13 {
		return false
	}
	for _, bad := range []string{"NULL", "DES", "RC4", "PSK"} {
		if strings.Contains(c.RFC, bad) {
			return false
		}
	}
	return true
}

// highest is the protocol a TLS 1.2 ClientHello negotiates.
func highest(s *model.Server) (model.Protocol, bool) {
	for _, p := range []model.Protocol{model.TLS12, model.TLS11, model.TLS10, model.SSLv3} {
		if s.Offers(p) {
			return p, true
		}
	}
	return 0, false
}

// state is what run_fs() learns from its cipher probes.
type state struct {
	found           []*ciphers.Cipher // FS ciphers found, cipher-mapping.txt order
	ecdhe, ffdhe    bool              // ecdhe_offered, ffdhe_offered
	tls13, tls12    bool              // fs_tls13_offered, fs_tls12_offered
	rsa, ecdsa, dss bool              // a cipher to probe TLS 1.2 signature algorithms with
}

// probe replays the cipher probes of run_fs(): TLS 1.3 and TLS 1.2 ClientHellos with all FS ciphers, each
// time leaving out the cipher found, so the ciphers of TLS 1.3 and of the highest protocol up to TLS 1.2.
func probe(s *model.Server) state {
	var st state
	low, hasLow := highest(s)
	offered := map[string]model.Protocol{}
	for _, oc := range s.Ciphers {
		if oc.Protocol == model.TLS13 && s.Offers(model.TLS13) || hasLow && oc.Protocol == low {
			if _, dup := offered[oc.Code]; !dup || oc.Protocol == model.TLS13 {
				offered[oc.Code] = oc.Protocol
			}
		}
	}
	for _, c := range ciphers.All() {
		p, ok := offered[c.Code]
		if !ok || !isFS(c) {
			continue
		}
		st.found = append(st.found, c)
		if p == model.TLS13 {
			st.tls13 = true
		} else if p == model.TLS12 {
			st.tls12 = true
		}
		if strings.HasPrefix(c.OpenSSL, "ECDHE-") || strings.HasPrefix(c.OpenSSL, "TLS_") || strings.HasPrefix(c.RFC, "TLS_ECDHE_") || p == model.TLS13 {
			st.ecdhe = true
		}
		if strings.HasPrefix(c.OpenSSL, "DHE-") || strings.HasPrefix(c.RFC, "TLS_DHE_") {
			st.ffdhe = true
		}
		if p == model.TLS12 {
			switch {
			case strings.HasPrefix(c.RFC, "TLS_DHE_RSA") || strings.HasPrefix(c.RFC, "TLS_ECDHE_RSA"):
				st.rsa = true
			case strings.HasPrefix(c.RFC, "TLS_ECDHE_ECDSA"):
				st.ecdsa = true
			case strings.HasPrefix(c.RFC, "TLS_DHE_DSS"):
				st.dss = true
			}
		}
	}
	return st
}

// Offered reports whether the server offers a cipher with forward secrecy.
func Offered(s *model.Server) bool { return len(probe(s).found) > 0 }

// name is how testssl.sh displays a cipher by default.
func name(c *ciphers.Cipher) string {
	if c.OpenSSL == "-" || c.OpenSSL == "" {
		return c.RFC
	}
	return c.OpenSSL
}

var curveIndex = func() map[string]int {
	m := map[string]int{}
	for i, c := range curvesOSSL {
		m[c] = i
	}
	return m
}()

// inCurveOrder returns the names in the order of testssl.sh's curve table, unknown names last.
func inCurveOrder(names []string) []string {
	out := append([]string(nil), names...)
	sort.SliceStable(out, func(i, j int) bool {
		a, aok := curveIndex[out[i]]
		b, bok := curveIndex[out[j]]
		if !aok {
			a = len(curvesOSSL)
		}
		if !bok {
			b = len(curvesOSSL)
		}
		return a < b
	})
	return out
}

func f(id, severity, text string) report.Finding {
	return report.Finding{ID: id, Severity: severity, Finding: text}
}

// Findings returns the "fs" section in testssl.sh's order.
func Findings(s *model.Server) []report.Finding {
	st := probe(s)
	var out []report.Finding
	if len(st.found) == 0 {
		out = append(out, f("FS", "MEDIUM", "No ciphers supporting Forward Secrecy offered"))
	} else {
		var names []string
		for _, c := range st.found {
			names = append(names, name(c))
		}
		out = append(out, f("FS", "OK", "offered"), f("FS_ciphers", "INFO", strings.Join(names, " ")))
	}

	// KEMs and curves are only probed when an ECDHE (or TLS 1.3) cipher was found, but always reported
	var kems, curves []string
	low := 1000
	if st.ecdhe {
		kems = inCurveOrder(s.KEMs)
		curves = inCurveOrder(s.ECDHECurves)
		for _, c := range curves {
			if i, ok := curveIndex[c]; ok {
				if bits, _ := strconv.Atoi(curvesBits[i]); bits < low {
					low = bits
				}
			}
		}
	}
	if len(kems) > 0 {
		out = append(out, f("FS_KEMs", "OK", strings.Join(kems, " ")))
	} else {
		out = append(out, f("FS_KEMs", "MEDIUM", "No KEMs offered, no PQ safe key exchange"))
	}
	sev := "OK"
	switch {
	case len(curves) == 0 || low <= 163:
		sev = "MEDIUM"
	case low <= 193:
		sev = "LOW"
	case low <= 224:
		sev = "INFO"
	}
	out = append(out, f("FS_ECDHE_curves", sev, strings.Join(curves, " ")))

	if dh, ok := dhGroups(s, st); ok {
		out = append(out, dh)
	}
	if st.tls12 {
		out = append(out, sigAlgs("FS_TLS12_sig_algs", s.SigAlgsTLS12))
	}
	if st.tls13 {
		out = append(out, sigAlgs("FS_TLS13_sig_algs", s.SigAlgsTLS13))
	}
	return out
}

// dhGroups is the DH_groups finding: the RFC 7919 groups found with TLS 1.3 and TLS 1.2, or else the group
// of the TLS 1.2 DHE ciphers.
func dhGroups(s *model.Server, st state) (report.Finding, bool) {
	if !st.tls13 && !st.ffdhe {
		return report.Finding{}, false
	}
	var groups []string
	for _, g := range ffdheGroups {
		for _, have := range s.FFDHEGroups {
			if have == g {
				groups = append(groups, g)
			}
		}
	}
	if len(groups) > 0 {
		return f("DH_groups", "OK", strings.Join(groups, " ")), true
	}
	if !st.ffdhe || s.DHGroupTLS12 == "" {
		return report.Finding{}, false
	}
	text := s.DHGroupTLS12
	if strings.Contains(text, "Unknown") {
		text = fmt.Sprintf("%s (%d bits)", text, s.DHGroupTLS12Bits)
	}
	sev := "OK"
	switch bits := s.DHGroupTLS12Bits; {
	case strings.Contains(s.DHGroupTLS12, "ffdhe"):
	case bits <= 600:
		sev = "CRITICAL"
	case bits <= 800:
		sev = "HIGH"
	case bits <= 1280:
		sev = "MEDIUM"
	case bits < 2048:
		sev = "INFO"
	}
	return f("DH_groups", sev, text), true
}

// sigAlgs rates a signature algorithm list: CRITICAL when nothing but SHA1 and MD5 (or nothing) was found.
func sigAlgs(id string, algs []string) report.Finding {
	list := strings.Join(algs, " ")
	strong := false
	for _, a := range algs {
		if !strings.HasSuffix(a, "+SHA1") && !strings.HasSuffix(a, "+MD5") {
			strong = true
		}
	}
	switch {
	case !strong:
		return f(id, "CRITICAL", list)
	case strings.Contains(list, "MD5"):
		return f(id, "HIGH", list)
	case strings.Contains(list, "SHA1"):
		return f(id, "LOW", list)
	}
	return f(id, "INFO", list)
}

// State is what run_fs()'s cipher probes find, for the probe engine, which measures the rest of run_fs()
// (curves, groups, signature algorithms) with the same cipher lists.
type State struct {
	// Found are the forward secret ciphers of TLS 1.3 and of the highest protocol up to TLS 1.2, in
	// cipher-mapping.txt order.
	Found []*ciphers.Cipher
	// ECDHE: an ECDHE or TLS 1.3 cipher was found; FFDHE: a DHE cipher. TLS13 and TLS12: a forward secret
	// cipher with that protocol.
	ECDHE, FFDHE, TLS13, TLS12 bool
}

// Probe returns what run_fs()'s cipher probes find on the server.
func Probe(s *model.Server) State {
	st := probe(s)
	return State{Found: st.found, ECDHE: st.ecdhe, FFDHE: st.ffdhe, TLS13: st.tls13, TLS12: st.tls12}
}

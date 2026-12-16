// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package probe

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"io/fs"
	"math/big"
	"strconv"
	"strings"
	"sync"

	"github.com/chieftools/testssl.go/internal/ciphers"
	fsec "github.com/chieftools/testssl.go/internal/fs"
	"github.com/chieftools/testssl.go/internal/model"
	"github.com/chieftools/testssl.go/upstream"
)

// The rest of run_fs: which ECDHE curves and KEMs, which RFC 7919 groups and which signature algorithms the
// server supports, with the forward secret ciphers already found. Like testssl.sh, the curves are tested
// first with s_client and the curves its OpenSSL knows, then with testssl.sh's own hello and all curves;
// the groups and signature algorithms with testssl.sh's own hello only. Each test offers what is left,
// takes the server's pick, and repeats until the server picks nothing new.

// osslSupportedCurves is OSSL_SUPPORTED_CURVES of the OpenSSL in Cert Chief's testssl.sh image:
// `openssl list -tls1_2 -tls-groups`, then the additions of -tls1_3, with testssl.sh's renames.
var osslSupportedCurves = map[string]bool{}

func init() {
	for _, c := range strings.Fields(`sect163r1 sect193r1 sect193r2 sect239k1 secp160k1 secp160r1 secp160r2
		secp192k1 prime192v1 secp224k1 secp224r1 secp256k1 prime256v1 secp384r1 secp521r1 brainpoolP256r1
		brainpoolP384r1 brainpoolP512r1 X25519 X448 brainpoolP256r1tls13 brainpoolP384r1tls13
		brainpoolP512r1tls13 ffdhe2048 ffdhe3072 ffdhe4096 ffdhe6144 ffdhe8192 MLKEM512 MLKEM768 MLKEM1024
		SecP256r1MLKEM768 X25519MLKEM768 SecP384r1MLKEM1024`) {
		osslSupportedCurves[c] = true
	}
}

// tls13CipherList is TLS13_CIPHER, the suites of the "all+" hello of the TLS 1.3 signature algorithm test.
var tls13CipherList = []uint16{0x1301, 0x1302, 0x1303, 0x1304, 0x1305, 0x00c6, 0x00c7, 0xc0b4, 0xc0b5}

func hexCode(s string) uint16 {
	v, _ := strconv.ParseUint(strings.ReplaceAll(s, ",", ""), 16, 16)
	return uint16(v)
}

func codeOf(c *ciphers.Cipher) uint16 { return uint16(c.Bytes[0])<<8 | uint16(c.Bytes[1]) }

// fsLists are the cipher lists run_fs builds from the forward secret ciphers found.
type fsLists struct {
	ecdheNames      []string // ecdhe_cipher_list: OpenSSL names of the ECDHE ciphers below TLS 1.3
	tls13           []uint16 // tls13_cipher_list
	ecdheHex        []uint16 // ecdhe_cipher_list_hex: ECDHE and TLS 1.3 ciphers
	ffdheHex        []uint16 // ffdhe_cipher_list_hex: DHE and TLS 1.3 ciphers
	rsa, ecdsa, dss uint16
}

func makeFSLists(found []*ciphers.Cipher) fsLists {
	var l fsLists
	for _, c := range found {
		o, rfc, code := c.OpenSSL, c.RFC, codeOf(c)
		tls13 := strings.HasPrefix(o, "TLS_")
		if strings.HasPrefix(o, "ECDHE-") || tls13 || strings.HasPrefix(rfc, "TLS_ECDHE_") {
			l.ecdheHex = append(l.ecdheHex, code)
			if o != "-" {
				if tls13 {
					l.tls13 = append(l.tls13, code)
				} else {
					l.ecdheNames = append(l.ecdheNames, o)
				}
			}
		}
		if strings.HasPrefix(o, "DHE-") || strings.HasPrefix(rfc, "TLS_DHE_") || tls13 {
			l.ffdheHex = append(l.ffdheHex, code)
		}
		switch {
		case l.rsa == 0 && (strings.HasPrefix(rfc, "TLS_DHE_RSA") || strings.HasPrefix(rfc, "TLS_ECDHE_RSA") ||
			strings.HasPrefix(o, "DHE-RSA-") || strings.HasPrefix(o, "ECDHE-RSA-")):
			l.rsa = code
		case l.ecdsa == 0 && (strings.HasPrefix(rfc, "TLS_ECDHE_ECDSA") || strings.HasPrefix(o, "ECDHE-ECDSA-")):
			l.ecdsa = code
		case l.dss == 0 && (strings.HasPrefix(rfc, "TLS_DHE_DSS") || strings.HasPrefix(o, "DHE-DSS-")):
			l.dss = code
		}
	}
	return l
}

// stripInconsistent is strip_inconsistent_ciphers for a TLS 1.2 hello: no TLS 1.3 suites.
func stripInconsistent(list []uint16) []uint16 {
	var out []uint16
	for _, c := range list {
		if c>>8 == 0x13 && c&0xff <= 7 || c == 0x00c6 || c == 0x00c7 || c == 0xc0b4 || c == 0xc0b5 ||
			c >= 0xc103 && c <= 0xc106 {
			continue
		}
		out = append(out, c)
	}
	return out
}

// FS measures the curves, KEMs, RFC 7919 groups and signature algorithms of run_fs. It needs the ciphers
// from Ciphers.
func (sc *Scan) FS(ctx context.Context, s *model.Server) error {
	sc.mark(s)
	st := fsec.Probe(s)
	if len(st.Found) == 0 {
		return nil
	}
	l := makeFSLists(st.Found)
	if st.ECDHE {
		supported := make([]bool, len(curvesHex))
		if err := sc.curvesOpenSSL(ctx, st, l, supported); err != nil {
			return err
		}
		if err := sc.curvesSockets(ctx, st, l, supported); err != nil {
			return err
		}
		for i, ok := range supported {
			if !ok {
				continue
			}
			if name := curvesOSSL[i]; strings.Contains(name, "KEM") || strings.Contains(name, "Kyber") {
				s.KEMs = append(s.KEMs, name)
			} else {
				s.ECDHECurves = append(s.ECDHECurves, name)
			}
		}
	}
	if st.TLS13 || st.FFDHE {
		if err := sc.ffdheGroups(ctx, st, l, s); err != nil {
			return err
		}
	}
	return sc.sigAlgs(ctx, st, l, s)
}

// curveIndex finds the curve of a group among the curves not yet supported, within [low, high).
func curveIndex(g uint16, supported []bool, low, high int) (int, bool) {
	for i := low; i < high; i++ {
		if !supported[i] && hexCode(curvesHex[i]) == g {
			return i, true
		}
	}
	return 0, false
}

// replyCurve is the ECDHE curve or TLS 1.3 group the server chose, false for any other key exchange.
func replyCurve(r *Reply) (uint16, bool) {
	if r.Version >= 0x0304 {
		return r.Group, r.Group != 0
	}
	c, ok := ciphers.ByCode(ciphers.CodeOf([]byte{byte(r.Cipher >> 8), byte(r.Cipher)}))
	if !ok || c.Kx != "ECDH" || r.Group == 0 {
		return 0, false
	}
	return r.Group, true
}

// sclient sends what `s_client <proto> -cipher <ecdhe_cipher_list> -ciphersuites <tls13_cipher_list>
// -curves <groups>` sends after s_client_options; nil if s_client wouldn't connect at all.
func (sc *Scan) sclient(ctx context.Context, tls13 bool, l fsLists, groups []uint16) (*Reply, error) {
	h := OpenSSLHello{Range: true, Min: VersionTLS10, Version: VersionTLS12, Groups: groups, SNI: sc.Target.SNI}
	if len(l.ecdheNames) == 0 {
		// an empty -cipher is left out: OpenSSL's default list at the default security level
		h.Ciphers, h.DefaultSecLevel = OpenSSLDefaultCiphers, true
	} else {
		for _, name := range l.ecdheNames {
			if c, ok := ciphers.ByName(name); ok && sc.ossl().Supports(codeOf(c)) {
				h.Ciphers = append(h.Ciphers, codeOf(c))
			}
		}
		if len(h.Ciphers) == 0 {
			return nil, nil // "no cipher match"
		}
	}
	if tls13 {
		// without TLS 1.3 suites s_client_options adds -no_tls1_3
		for _, c := range l.tls13 {
			if sc.ossl().Supports(c) {
				h.TLS13 = append(h.TLS13, c)
			}
		}
		if len(h.TLS13) > 0 {
			h.Version = VersionTLS13
		}
	}
	return sc.send(ctx, h)
}

func (sc *Scan) curvesOpenSSL(ctx context.Context, st fsec.State, l fsLists, supported []bool) error {
	n, nOSSL := len(curvesHex), 0
	for _, c := range curvesOSSL {
		if osslSupportedCurves[c] {
			nOSSL++
		}
	}
	// s_client takes at most 28 curves, so with more they're tested in two halves
	rounds := [][2]int{{0, n}}
	if nOSSL > 28 {
		rounds = [][2]int{{0, n / 2}, {n / 2, n}}
	}
	noRSA := !strings.Contains(strings.Join(l.ecdheNames, ":"), "RSA")
	for _, rd := range rounds {
		low, high := rd[0], rd[1]
		protos := []bool{false} // -no_tls1_3
		if st.TLS13 {
			protos = []bool{true, false} // -no_ssl2 (dropped: no protocol option), -no_tls1_3
		}
		for _, tls13 := range protos {
			// offer: the curves not found; with appendFound the ones found too (ECDSA certificates)
			try := func(appendFound bool) error {
				for {
					var groups []uint16
					for i := low; i < high; i++ {
						if (!tls13 || curvesDeprecated[i] != "true") && osslSupportedCurves[curvesOSSL[i]] && !supported[i] {
							groups = append(groups, hexCode(curvesHex[i]))
						}
					}
					if len(groups) == 0 {
						return nil
					}
					if appendFound {
						for i := low; i < high; i++ {
							if supported[i] {
								groups = append(groups, hexCode(curvesHex[i]))
							}
						}
					}
					r, err := sc.sclient(ctx, tls13, l, groups)
					if err != nil || r == nil || !r.OK() {
						return err
					}
					g, ok := replyCurve(r)
					if !ok {
						return nil
					}
					i, ok := curveIndex(g, supported, low, high)
					if !ok {
						return nil
					}
					supported[i] = true
				}
			}
			if err := try(false); err != nil {
				return err
			}
			if !tls13 && noRSA {
				if err := try(true); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (sc *Scan) socketGroups(ctx context.Context, version byte, list []uint16, groups []uint16) (*Reply, error) {
	return sc.send(ctx, Hello{Version: version, Ciphers: append(append([]uint16{}, list...), SCSVRenegotiation),
		Mode: "ephemeralkey", SNI: sc.Target.SNI, Extra: extension(0x000a, list16(groups))})
}

func (sc *Scan) curvesSockets(ctx context.Context, st fsec.State, l fsLists, supported []bool) error {
	protos := []byte{VersionTLS12}
	if st.TLS13 {
		protos = []byte{VersionTLS13, VersionTLS12}
	}
	noRSA := !strings.Contains(strings.Join(l.ecdheNames, ":"), "RSA")
	for _, v := range protos {
		list := l.ecdheHex
		if v == VersionTLS12 {
			if list = stripInconsistent(list); len(list) == 0 {
				continue
			}
		}
		try := func(appendFound bool) error {
			for {
				var groups []uint16
				for i := range curvesHex {
					if (curvesDeprecated[i] != "true" || v == VersionTLS12) && !supported[i] {
						groups = append(groups, hexCode(curvesHex[i]))
					}
				}
				if len(groups) == 0 {
					return nil
				}
				if appendFound {
					for i := range curvesHex {
						if supported[i] {
							groups = append(groups, hexCode(curvesHex[i]))
						}
					}
				}
				r, err := sc.socketGroups(ctx, v, list, groups)
				if err != nil || !r.OK() {
					return err
				}
				g, ok := replyCurve(r)
				if !ok {
					return nil
				}
				i, ok := curveIndex(g, supported, 0, len(curvesHex))
				if !ok {
					return nil
				}
				supported[i] = true
			}
		}
		if err := try(false); err != nil {
			return err
		}
		if v == VersionTLS12 && noRSA {
			if err := try(true); err != nil {
				return err
			}
		}
	}
	return nil
}

// dhCurveFound is run_fs's curve_found for a reply: the RFC 7919 group of the key exchange, or other text
// for any other (EC)DH key exchange, "" without one.
func dhCurveFound(r *Reply) string {
	if r.Version >= 0x0304 {
		if r.Group >= 0x100 && r.Group <= 0x104 {
			return ffdheGroupsOutput[r.Group-0x100]
		}
		if r.Group != 0 {
			return "other"
		}
		return ""
	}
	if len(r.DHPrime) > 0 {
		if g := rfc7919Group(r.DHPrime); g != "" {
			return g
		}
		return fmt.Sprintf("%d bits", r.DHBits)
	}
	if r.Group != 0 {
		return "other"
	}
	return ""
}

// rfc7919Group names an RFC 7919 prime ("ffdhe2048"), "" for any other.
func rfc7919Group(p []byte) string {
	for i := range ffdheGroupsHex {
		k := privateKey(uint16(0x100 + i))
		if len(k) == 1 {
			if d, ok := k[0].(dhPart); ok && bytes.Equal(d.p.Bytes(), p) {
				return ffdheGroupsOutput[i]
			}
		}
	}
	return ""
}

var (
	primesOnce sync.Once
	primes     map[string]string
)

// commonPrime names a DH prime as get_common_prime does: the group from etc/common-primes.txt, which has
// the groups OpenSSL knows by name too, or "Unknown DH group".
func commonPrime(p []byte) string {
	primesOnce.Do(func() {
		primes = map[string]string{}
		data, err := fs.ReadFile(upstream.Files, "etc/common-primes.txt")
		if err != nil {
			return
		}
		name := ""
		sc := bufio.NewScanner(bytes.NewReader(data))
		sc.Buffer(nil, 1<<20)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if strings.HasPrefix(line, "#") {
				if a, b := strings.Index(line, `"`), strings.LastIndex(line, `"`); a >= 0 && b > a {
					name = line[a+1 : b]
				}
				continue
			}
			if line != "" && name != "" {
				primes[strings.ToUpper(line)] = name
				name = ""
			}
		}
	})
	if name, ok := primes[strings.ToUpper(hex.EncodeToString(p))]; ok {
		return name
	}
	return "Unknown DH group"
}

func (sc *Scan) ffdheGroups(ctx context.Context, st fsec.State, l fsLists, s *model.Server) error {
	supported := make([]bool, len(ffdheGroupsHex))
	var protos []byte
	if st.TLS13 {
		protos = append(protos, VersionTLS13)
	}
	if st.FFDHE {
		protos = append(protos, VersionTLS12)
	}
	found := ""
	var last *Reply
	for _, v := range protos {
		for {
			var groups []uint16
			for i, h := range ffdheGroupsHex {
				if !supported[i] {
					groups = append(groups, hexCode(h))
				}
			}
			if len(groups) == 0 {
				break
			}
			r, err := sc.socketGroups(ctx, v, l.ffdheHex, groups)
			if err != nil {
				return err
			}
			last = r
			if !r.OK() {
				break
			}
			found = dhCurveFound(r)
			if !strings.HasPrefix(found, "ffdhe") {
				break
			}
			if v == VersionTLS12 && s.DHGroupTLS12 == "" {
				// DH_GROUP_OFFERED, which run_logjam reports then
				s.DHGroupTLS12 = "RFC7919/" + found
				s.DHGroupTLS12Bits, _ = strconv.Atoi(strings.TrimPrefix(found, "ffdhe"))
			}
			i := 0
			for ; i < len(supported); i++ {
				if !supported[i] && ffdheGroupsOutput[i] == found {
					break
				}
			}
			if i == len(supported) {
				break
			}
			supported[i] = true
		}
	}
	for i, ok := range supported {
		if ok {
			s.FFDHEGroups = append(s.FFDHEGroups, ffdheGroupsOutput[i])
		}
	}
	if st.FFDHE && len(s.FFDHEGroups) == 0 && found == "" {
		r, err := sc.send(ctx, Hello{Version: VersionTLS12,
			Ciphers: append(append([]uint16{}, l.ffdheHex...), SCSVRenegotiation), Mode: "ephemeralkey", SNI: sc.Target.SNI})
		if err != nil {
			return err
		}
		last = r
		if r.OK() {
			found = dhCurveFound(r)
		}
	}
	// no RFC 7919 group: the group of the last key exchange, by its prime
	if len(s.FFDHEGroups) == 0 && found != "" && last != nil && len(last.DHPrime) > 0 {
		s.DHGroupTLS12 = commonPrime(last.DHPrime)
		s.DHGroupTLS12Bits = new(big.Int).SetBytes(last.DHPrime).BitLen()
	}
	return nil
}

// sigAlgName is the name parse_tls_serverhello gives a signature algorithm ("RSA-PSS-RSAE+SHA256").
func sigAlgName(code uint16) string {
	hash, sig := byte(code>>8), byte(code)
	switch {
	case hash == 8 && (sig >= 4 && sig <= 11 || sig >= 0x1a && sig <= 0x1c):
		names := map[byte]string{4: "RSA-PSS-RSAE+SHA256", 5: "RSA-PSS-RSAE+SHA384", 6: "RSA-PSS-RSAE+SHA512",
			7: "Ed25519", 8: "Ed448", 9: "RSA-PSS-PSS+SHA256", 10: "RSA-PSS-PSS+SHA384", 11: "RSA-PSS-PSS+SHA512",
			0x1a: "ECDSA-BRAINPOOL+SHA256", 0x1b: "ECDSA-BRAINPOOL+SHA384", 0x1c: "ECDSA-BRAINPOOL+SHA512"}
		return names[sig]
	case hash >= 1 && hash <= 6 && sig >= 1 && sig <= 3:
		return []string{"RSA", "DSA", "ECDSA"}[sig-1] + "+" + []string{"MD5", "SHA1", "SHA224", "SHA256", "SHA384", "SHA512"}[hash-1]
	case hash == 7 && sig == 8:
		return "sm2sig_sm3"
	case hash == 9 && (sig >= 4 && sig <= 6 || sig >= 0x11 && sig <= 0x1c):
		names := map[byte]string{4: "ML-DSA-44", 5: "ML-DSA-65", 6: "ML-DSA-87",
			0x11: "SLH-DSA-SHA2-128s", 0x12: "SLH-DSA-SHA2-128f", 0x13: "SLH-DSA-SHA2-192s", 0x14: "SLH-DSA-SHA2-192f",
			0x15: "SLH-DSA-SHA2-256s", 0x16: "SLH-DSA-SHA2-256f", 0x17: "SLH-DSA-SHAKE-128s", 0x18: "SLH-DSA-SHAKE-128f",
			0x19: "SLH-DSA-SHAKE-192s", 0x1a: "SLH-DSA-SHAKE-192f", 0x1b: "SLH-DSA-SHAKE-256s", 0x1c: "SLH-DSA-SHAKE-256f"}
		return names[sig]
	}
	return ""
}

func (sc *Scan) sigAlgs(ctx context.Context, st fsec.State, l fsLists, s *model.Server) error {
	type pass struct {
		tls13  bool
		half   int    // TLS 1.3: 1 for the first 17 algorithms, 2 for the rest
		cipher uint16 // TLS 1.2
		auth   byte   // TLS 1.2: 1 RSA, 2 DSA, 3 ECDSA
	}
	var passes []pass
	if st.TLS13 {
		passes = append(passes, pass{tls13: true, half: 1}, pass{tls13: true, half: 2})
	}
	if st.TLS12 {
		for _, p := range []pass{{cipher: l.rsa, auth: 1}, {cipher: l.ecdsa, auth: 3}, {cipher: l.dss, auth: 2}} {
			if p.cipher != 0 {
				passes = append(passes, p)
			}
		}
	}
	tls12, tls13 := make([]bool, len(sigAlgsHex)), make([]bool, len(sigAlgsHex))
	for _, p := range passes {
		done := tls12
		if p.tls13 {
			done = tls13
		}
		for {
			// the algorithms not found, last first
			var algs []uint16
			for i, h := range sigAlgsHex {
				code := hexCode(h)
				if done[i] {
					continue
				}
				switch {
				case p.tls13 && (p.half == 1) != (i <= 16):
					continue
				case !p.tls13 && p.auth == 2 && byte(code) != 2:
					continue
				case !p.tls13 && p.auth != 2 && byte(code) != p.auth && code>>8 != 8:
					continue
				}
				algs = append([]uint16{code}, algs...)
			}
			if len(algs) == 0 {
				break
			}
			extra := extension(0x000d, list16(algs))
			var h Hello
			if p.tls13 {
				h = Hello{Version: VersionTLS13, Ciphers: tls13CipherList, Mode: "all+", SNI: sc.Target.SNI, Extra: extra}
			} else {
				h = Hello{Version: VersionTLS12, Ciphers: []uint16{p.cipher, SCSVRenegotiation}, Mode: "ephemeralkey", SNI: sc.Target.SNI, Extra: extra}
			}
			r, err := sc.send(ctx, h)
			if err != nil {
				return err
			}
			if p.tls13 && (r.Version != 0x0304 || !r.Decrypted) || !p.tls13 && r.Version != 0x0303 {
				break
			}
			name := sigAlgName(r.SigAlg)
			i := 0
			for ; i < len(sigAlgsStrings); i++ {
				if sigAlgsStrings[i] == name {
					break
				}
			}
			if i == len(sigAlgsStrings) || done[i] {
				break
			}
			done[i] = true
			if p.tls13 {
				s.SigAlgsTLS13 = append(s.SigAlgsTLS13, name)
			} else {
				s.SigAlgsTLS12 = append(s.SigAlgsTLS12, name)
			}
		}
	}
	return nil
}

// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package clientsim

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/chieftools/testssl.go/internal/ciphers"
	"github.com/chieftools/testssl.go/internal/model"
)

// Kx is the key exchange of a simulated handshake.
type Kx = model.ClientKx

// Answer is what the server negotiated with a simulated client.
type Answer = model.ClientAnswer

var protoText = map[uint16]string{0x0300: "SSLv3  ", 0x0301: "TLSv1.0", 0x0302: "TLSv1.1", 0x0303: "TLSv1.2", 0x0304: "TLSv1.3"}

// Finding formats the answer as testssl.sh's clientsimulation-* finding, spaces included (cipher names as
// OpenSSL names, testssl.sh's default; fileout strips the trailing spaces of DH without a group).
func Finding(a Answer) string {
	if !a.Connects {
		return "No connection"
	}
	name := a.Cipher
	if c, ok := ciphers.ByCode(a.Cipher); ok {
		name = c.OpenSSL
		if name == "" || a.Version == 0x0304 {
			name = c.RFC
		}
	}
	kx := "     "
	switch a.Kx.Kind {
	case "KEM":
		kx += fmt.Sprintf("%-12s", a.Kx.Group)
	case "ECDH", "DH":
		group := ""
		if a.Kx.Group != "" {
			group = "(" + a.Kx.Group + ")"
		}
		kx += fmt.Sprintf("%-12s", fmt.Sprintf("%d bit %s", a.Kx.Bits, a.Kx.Kind)) + " " + group
	default:
		kx += "no FS"
	}
	return strings.TrimRight(protoText[a.Version]+" "+name+" "+kx, " ")
}

// ParseFinding reads a clientsimulation-* finding back into an answer (whitespace aside).
func ParseFinding(f string) (Answer, bool) {
	fs := strings.Fields(f)
	if f == "No connection" {
		return Answer{}, true
	}
	if len(fs) < 3 {
		return Answer{}, false
	}
	var a Answer
	for v, t := range protoText {
		if strings.TrimSpace(t) == fs[0] {
			a.Version = v
		}
	}
	c, ok := ciphers.ByName(fs[1])
	if a.Version == 0 || !ok {
		return Answer{}, false
	}
	a.Connects, a.Cipher = true, c.Code
	rest := fs[2:]
	switch {
	case len(rest) == 2 && rest[0] == "no" && rest[1] == "FS":
	case len(rest) == 1:
		a.Kx = Kx{Kind: "KEM", Group: rest[0]}
	case len(rest) >= 3 && rest[1] == "bit":
		bits, err := strconv.Atoi(rest[0])
		if err != nil {
			return Answer{}, false
		}
		a.Kx = Kx{Kind: rest[2], Bits: bits}
		if len(rest) == 4 {
			a.Kx.Group = strings.Trim(rest[3], "()")
		}
	default:
		return Answer{}, false
	}
	return a, true
}

// plan is what Simulate knows of one client before any handshake.
type plan struct {
	c       Client
	version uint16 // highest protocol both offer, 0 for none
	ck      string // what the server's cipher choice depends on
	gks     map[string]string
	// offers are the groups the server's choice is made from, per key exchange class: for ECDHE the
	// supported groups the server supports, for TLS 1.3 the key shares it supports
	offers map[string][]string
	none   bool // no common protocol or cipher: no connection without asking
}

// kxClass is the kind of key exchange a cipher suite leads to, which decides what of the client's groups
// the server looks at.
func kxClass(version uint16, code string) string {
	if version == 0x0304 {
		return "tls13"
	}
	c, ok := ciphers.ByCode(code)
	switch {
	case !ok:
		return ""
	case strings.HasPrefix(c.Kx, "ECDH"):
		return "ecdhe"
	case strings.HasPrefix(c.Kx, "DH"):
		return "dhe"
	}
	return ""
}

func newPlan(c Client, s *model.Server) plan {
	p := plan{c: c, gks: map[string]string{}, offers: map[string][]string{}}
	h, err := ParseHello(c.HandshakeHex)
	if err != nil {
		return p
	}
	var proto model.Protocol
	for v := h.Highest(); v >= c.Lowest && v >= 0x0300; v-- {
		if pr, ok := versions[v]; ok && s.Offers(pr) {
			proto, p.version = pr, v
			break
		}
	}
	if p.version == 0 {
		p.none = true
		return p
	}
	supported := map[string]bool{}
	for _, oc := range s.CiphersFor(proto) {
		supported[oc.Code] = true
	}
	// Up to TLS 1.2 an ECDSA certificate's curve has to be among the client's groups (RFC 8422 section
	// 5.1). Some servers insist and others don't, so such a client speaks only for itself.
	noECDSA := false
	if curve := ecdsaCurve(s); curve != "" && proto != model.TLS13 && slices.Contains(h.Extensions, 10) {
		noECDSA = true
		for _, g := range h.Groups {
			if GroupNames[g] == curve {
				noECDSA = false
			}
		}
	}
	var list []string
	chachaFirst, unknown := false, false
	for i, code := range h.Ciphers {
		cc, ok := ciphers.ByCode(code)
		if !ok {
			unknown = true
		}
		if i == 0 && ok && strings.Contains(cc.Enc, "ChaCha") {
			chachaFirst = true
		}
		if supported[code] {
			list = append(list, code)
		}
	}
	if len(list) == 0 && !unknown {
		p.none = true
		return p
	}
	ck := fmt.Sprintf("%04x ", p.version)
	if noECDSA {
		ck = "no-ecdsa-curve " + c.Short + " " + ck
	}
	// A protocol only the legacy version allows, not the supported_versions extension: servers that know
	// TLS 1.3 refuse it, older ones negotiate it. Such a client speaks only for itself.
	if len(h.Versions) > 0 && !slices.Contains(h.Versions, p.version) {
		ck = "legacy-version " + c.Short + " " + ck
	}
	switch s.Order[proto] {
	case model.OrderServer:
		// the server's first choice among the client's suites
		for _, oc := range s.CiphersFor(proto) {
			if slices.Contains(list, oc.Code) {
				ck += "pick " + oc.Code
				break
			}
		}
	case model.OrderServerChaCha:
		// BoringSSL's equal preference groups let the client's order decide within a group
		ck += fmt.Sprintf("chacha %v %s", chachaFirst, strings.Join(list, ":"))
	case model.OrderClient:
		if len(list) > 0 {
			ck += "first " + list[0]
		}
	default:
		ck += "list " + strings.Join(list, ":")
	}
	p.ck = ck

	have := map[string]bool{}
	for _, l := range [][]string{s.Groups, s.ECDHECurves, s.KEMs, s.FFDHEGroups} {
		for _, g := range l {
			have[canonGroup(g)] = true
		}
	}
	groupList := func(ids []uint16, keep func(string) bool) []string {
		var out []string
		for _, id := range ids {
			if n := GroupNames[id]; keep(n) {
				out = append(out, n)
			}
		}
		return out
	}
	names := func(ids []uint16, keep func(string) bool) string { return strings.Join(groupList(ids, keep), ":") }
	isFF := func(n string) bool { return strings.HasPrefix(n, "ffdhe") }
	p.offers["ecdhe"] = groupList(h.Groups, func(n string) bool { return have[n] && !isFF(n) })
	p.offers["tls13"] = groupList(h.KeyShares, func(n string) bool { return have[n] })
	// ffdhe groups pick the DH parameters of RFC 7919 servers even where the model doesn't know them
	p.gks["dhe"] = fmt.Sprintf("%04x dhe %s", p.version, names(h.Groups, isFF))
	p.gks["ecdhe"] = fmt.Sprintf("%04x ecdhe %s", p.version, names(h.Groups, func(n string) bool { return have[n] && !isFF(n) }))
	p.gks["tls13"] = fmt.Sprintf("tls13 %s ks %s", names(h.Groups, func(n string) bool { return have[n] || isFF(n) }),
		names(h.KeyShares, func(n string) bool { return have[n] || isFF(n) }))
	return p
}

// ecdsaCurve is the curve of the server's ECDSA certificate, OpenSSL name, "" without one.
func ecdsaCurve(s *model.Server) string {
	for _, c := range s.Certs {
		if c.NoSNI {
			continue
		}
		cert, err := x509.ParseCertificate(c.DER)
		if err != nil {
			continue
		}
		if k, ok := cert.PublicKey.(*ecdsa.PublicKey); ok {
			switch k.Curve {
			case elliptic.P256():
				return "prime256v1"
			case elliptic.P384():
				return "secp384r1"
			case elliptic.P521():
				return "secp521r1"
			}
		}
	}
	return ""
}

func (p plan) key() string {
	return p.ck + " | " + strings.Join([]string{p.gks["dhe"], p.gks["ecdhe"], p.gks["tls13"]}, " | ")
}

// replayAlone are clients whose answer depends on more than their suites and groups, so they are always
// replayed and never answer for others. Java 11.0.2 gets TLS 1.2 from some servers that give every other
// TLS 1.3 client, with the same suites and groups, TLS 1.3 (24 of the corpus' 1,059 recent reports; not
// OpenSSL 3.5's behaviour, which gives it TLS 1.3).
var replayAlone = map[string]bool{"java_1102": true}

// Simulate works out what the server negotiates with each client, replaying as few of the clients'
// recorded hellos as it can. The server picks the cipher suite and the group independently: the suite from
// the suites the client offers (as a set where the server has its own order), the group from the groups
// it offers. So a client's suite can come from any replayed client with the same suites, and its group from
// any with the same groups. A replay that fails, or that the server answers with another protocol than
// expected, speaks only for clients with exactly the same offer.
//
// It returns the answers by client short name and the number of replays.
func Simulate(clients []Client, s *model.Server, replay func(Client) (Answer, error)) (map[string]Answer, int, error) {
	plans := make([]plan, len(clients))
	for i, c := range clients {
		plans[i] = newPlan(c, s)
	}
	type suite struct {
		version uint16
		cipher  string
	}
	cipherOf := map[string]suite{}
	groupOf := map[string]Kx{}
	learners := map[string]*learner{"ecdhe": {}, "tls13": {}}
	exact := map[string]Answer{}
	answers := map[string]Answer{}
	replays := 0

	resolve := func(p plan) (Answer, bool) {
		if p.none {
			return Answer{}, true
		}
		if a, ok := exact[p.key()]; ok {
			return a, true
		}
		if replayAlone[p.c.Short] {
			return Answer{}, false
		}
		su, ok := cipherOf[p.ck]
		if !ok {
			return Answer{}, false
		}
		a := Answer{Connects: true, Version: su.version, Cipher: su.cipher}
		class := kxClass(su.version, su.cipher)
		if class == "" {
			return a, true
		}
		kx, ok := groupOf[p.gks[class]]
		if !ok && class != "dhe" {
			if g, sure := learners[class].predict(p.offers[class]); sure {
				kx, ok = groupKx(su.version, g)
			}
		}
		if !ok {
			return a, false
		}
		a.Kx = kx
		return a, true
	}

	for {
		var open []plan
		for _, p := range plans {
			if _, done := answers[p.c.Short]; done {
				continue
			}
			if a, ok := resolve(p); ok {
				answers[p.c.Short] = Check(p.c, a)
				continue
			}
			open = append(open, p)
		}
		if len(open) == 0 {
			break
		}
		// replay the client that helps the most others: the one sharing its unanswered suites or groups
		// with the most open clients
		best, bestScore := 0, -1
		for i, p := range open {
			score := 0
			_, ckKnown := cipherOf[p.ck]
			for _, q := range open {
				if !ckKnown && q.ck == p.ck {
					score += 2
				}
				for class, gk := range p.gks {
					if _, known := groupOf[gk]; !known && q.gks[class] == gk {
						score++
					}
				}
			}
			if score > bestScore {
				best, bestScore = i, score
			}
		}
		p := open[best]
		a, err := replay(p.c)
		if err != nil {
			return nil, replays, err
		}
		replays++
		exact[p.key()] = a
		if replayAlone[p.c.Short] {
			answers[p.c.Short] = Check(p.c, a)
			continue
		}
		if a.Connects && a.Version == p.version {
			cipherOf[p.ck] = suite{a.Version, a.Cipher}
			if class := kxClass(a.Version, a.Cipher); class != "" {
				groupOf[p.gks[class]] = a.Kx
				if l := learners[class]; l != nil {
					l.observe(p.offers[class], groupName(a.Kx))
				}
			}
		}
	}
	return answers, replays, nil
}

// Check applies what testssl.sh checks on the client's side after the handshake: the protocol must
// be within the client's range and DH parameters within its limits.
func Check(c Client, a Answer) Answer {
	if !a.Connects {
		return a
	}
	if a.Version < c.Lowest || a.Version > c.Highest {
		return Answer{}
	}
	if a.Kx.Kind == "DH" {
		if c.MinDHBits != -1 && a.Kx.Bits < c.MinDHBits || c.MaxDHBits != -1 && a.Kx.Bits > c.MaxDHBits {
			return Answer{}
		}
	}
	return a
}

// learner works out how the server picks the group from what it picked for the clients replayed so far.
// It weighs two explanations: the server takes the client's first group, or the server ranks the groups
// itself. It predicts a group only where every explanation that fits the observations agrees, and only
// from the groups offered: a TLS 1.3 server asking for another key share (HelloRetryRequest) is beyond it,
// and once seen, it predicts nothing more.
type learner struct {
	obs      []observation
	disabled bool
}

type observation struct {
	offer  []string
	chosen string
}

func (l *learner) observe(offer []string, chosen string) {
	if !slices.Contains(offer, chosen) {
		l.disabled = true
		return
	}
	l.obs = append(l.obs, observation{offer, chosen})
}

func (l *learner) predict(offer []string) (string, bool) {
	if l == nil || l.disabled || len(offer) == 0 {
		return "", false
	}
	clientFirst := true
	for _, o := range l.obs {
		if o.chosen != o.offer[0] {
			clientFirst = false
		}
	}
	// the server's ranking: chosen beats every other group offered with it
	better := map[[2]string]bool{}
	for _, o := range l.obs {
		for _, g := range o.offer {
			if g != o.chosen {
				better[[2]string{o.chosen, g}] = true
			}
		}
	}
	groups := map[string]bool{}
	for k := range better {
		groups[k[0]], groups[k[1]] = true, true
	}
	for _, g := range offer {
		groups[g] = true
	}
	for k := range groups { // transitive closure
		for i := range groups {
			for j := range groups {
				if better[[2]string{i, k}] && better[[2]string{k, j}] {
					better[[2]string{i, j}] = true
				}
			}
		}
	}
	ranked := true
	for g := range groups {
		if better[[2]string{g, g}] {
			ranked = false // a cycle: no ranking explains the observations
		}
	}
	top := ""
	if ranked {
		for _, g := range offer {
			beatsAll := true
			for _, h := range offer {
				if h != g && !better[[2]string{g, h}] {
					beatsAll = false
				}
			}
			if beatsAll {
				top = g
			}
		}
	}
	switch {
	case clientFirst && ranked:
		if top == offer[0] {
			return top, true
		}
	case clientFirst:
		return offer[0], true
	case ranked && top != "":
		return top, true
	}
	return "", false
}

// groupKx is how testssl.sh shows the key exchange of each group, by group ID: from its table of
// ServerKeyExchange curves (TLS 1.2 and lower) and its table of key share groups (TLS 1.3).
type groupInfo struct {
	name         string // OpenSSL name, as GroupNames
	kx           Kx
	tls12, tls13 bool
}

var groupInfos = map[uint16]groupInfo{}

func init() {
	ecdh := func(id uint16, name, show string, bits int, tls12, tls13 bool) {
		groupInfos[id] = groupInfo{name, Kx{Kind: "ECDH", Bits: bits, Group: show}, tls12, tls13}
	}
	for i, c := range []struct {
		name, show string
		bits       int
	}{
		{"sect163k1", "K-163", 163}, {"sect163r1", "sect163r1", 162}, {"sect163r2", "B-163", 163},
		{"sect193r1", "sect193r1", 193}, {"sect193r2", "sect193r2", 193}, {"sect233k1", "K-233", 232},
		{"sect233r1", "B-233", 233}, {"sect239k1", "sect239k1", 238}, {"sect283k1", "K-283", 281},
		{"sect283r1", "B-283", 282}, {"sect409k1", "K-409", 407}, {"sect409r1", "B-409", 409},
		{"sect571k1", "K-571", 570}, {"sect571r1", "B-571", 570}, {"secp160k1", "secp160k1", 161},
		{"secp160r1", "secp160r1", 161}, {"secp160r2", "secp160r2", 161}, {"secp192k1", "secp192k1", 192},
		{"prime192v1", "P-192", 192}, {"secp224k1", "secp224k1", 225}, {"secp224r1", "P-224", 224},
		{"secp256k1", "secp256k1", 256}, {"prime256v1", "P-256", 256}, {"secp384r1", "P-384", 384},
		{"secp521r1", "P-521", 521}, {"brainpoolP256r1", "brainpoolP256r1", 256},
		{"brainpoolP384r1", "brainpoolP384r1", 384}, {"brainpoolP512r1", "brainpoolP512r1", 512},
		{"X25519", "X25519", 253}, {"X448", "X448", 448},
	} {
		id := uint16(i + 1)
		tls13 := id == 21 || id == 23 || id == 24 || id == 25 || id == 29 || id == 30
		ecdh(id, c.name, c.show, c.bits, true, tls13)
	}
	ecdh(31, "brainpoolP256r1tls13", "brainpoolP256r1tls13", 256, false, true)
	ecdh(32, "brainpoolP384r1tls13", "brainpoolP384r1tls13", 384, false, true)
	ecdh(33, "brainpoolP512r1tls13", "brainpoolP512r1tls13", 512, false, true)
	ecdh(41, "curveSM2", "curveSM2", 256, false, true)
	for i, bits := range []int{2048, 3072, 4096, 6144, 8192} {
		name := fmt.Sprintf("ffdhe%d", bits)
		groupInfos[uint16(0x100+i)] = groupInfo{name, Kx{Kind: "DH", Bits: bits, Group: name}, false, true}
	}
	for id, name := range map[uint16]string{
		512: "MLKEM512", 513: "MLKEM768", 514: "MLKEM1024", 4585: "SecP256r1MLKEM512", 4586: "MLKEM512X25519",
		4587: "SecP256r1MLKEM768", 4588: "X25519MLKEM768", 4589: "SecP384r1MLKEM1024", 4590: "curveSM2MLKEM768",
		4591: "MLKEM1024X448", 25497: "X25519Kyber768Draft00",
	} {
		groupInfos[id] = groupInfo{name, Kx{Kind: "KEM", Group: name}, false, true}
	}
	for id, g := range groupInfos {
		if _, ok := GroupNames[id]; !ok {
			GroupNames[id] = g.name
		}
	}
}

// KxOf is how testssl.sh shows the key exchange with the group the server chose: the key share group of a
// TLS 1.3 ServerHello or the curve of an ECDHE ServerKeyExchange. False for a group testssl.sh doesn't
// know, which leaves the handshake without forward secrecy in its eyes.
func KxOf(version, group uint16) (Kx, bool) {
	g, ok := groupInfos[group]
	if !ok || version >= 0x0304 && !g.tls13 || version < 0x0304 && !g.tls12 {
		return Kx{}, false
	}
	return g.kx, true
}

// groupKx is KxOf by OpenSSL name, for the learner's predictions.
func groupKx(version uint16, name string) (Kx, bool) {
	for id, g := range groupInfos {
		if g.name == name {
			return KxOf(version, id)
		}
	}
	return Kx{}, false
}

// groupName is the OpenSSL name of the group of a key exchange.
func groupName(kx Kx) string {
	for _, g := range groupInfos {
		if g.kx == kx {
			return g.name
		}
	}
	return ""
}

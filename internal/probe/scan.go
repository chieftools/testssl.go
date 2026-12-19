// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package probe

import (
	"context"
	"errors"
	"slices"
	"strings"

	"go.chief.tools/testssl.go/internal/ciphers"
	"go.chief.tools/testssl.go/internal/model"
	"go.chief.tools/testssl.go/internal/ossl"
)

// Target is the server a scan connects to: Addr is "ip:port", SNI the name sent (empty for none).
type Target struct {
	Addr string
	SNI  string
}

var versionByte = map[model.Protocol]byte{
	model.SSLv3: VersionSSL3, model.TLS10: VersionTLS10, model.TLS11: VersionTLS11,
	model.TLS12: VersionTLS12, model.TLS13: VersionTLS13,
}

var wireVersion = map[model.Protocol]uint16{
	model.SSLv3: 0x0300, model.TLS10: 0x0301, model.TLS11: 0x0302, model.TLS12: 0x0303, model.TLS13: 0x0304,
}

// candidates are the cipher suites cipher_pref_check tests for a protocol: the two byte suites of
// cipher-mapping.txt that fit it, in file order, ChaCha20 suites last.
func candidates(p model.Protocol) []uint16 {
	var plain, chacha []uint16
	for _, c := range ciphers.All() {
		if len(c.Bytes) != 2 {
			continue
		}
		switch p {
		case model.TLS13:
			if c.Protocol != "TLSv1.3" {
				continue
			}
		case model.TLS12:
			if c.Protocol == "TLSv1.3" {
				continue
			}
		default:
			if strings.Contains(c.RFC, "SHA256") || strings.Contains(c.RFC, "SHA384") ||
				strings.HasSuffix(c.RFC, "_CCM") || strings.HasSuffix(c.RFC, "_CCM_8") {
				continue
			}
		}
		code := uint16(c.Bytes[0])<<8 | uint16(c.Bytes[1])
		if strings.Contains(c.RFC, "CHACHA20") || strings.Contains(c.OpenSSL, "CHACHA20") {
			chacha = append(chacha, code)
		} else {
			plain = append(plain, code)
		}
	}
	return append(plain, chacha...)
}

func isChaCha(code uint16) bool {
	c, ok := ciphers.ByCode(ciphers.CodeOf([]byte{byte(code >> 8), byte(code)}))
	return ok && (strings.Contains(c.RFC, "CHACHA20") || strings.Contains(c.OpenSSL, "CHACHA20"))
}

// Scan measures one server.
type Scan struct {
	D      *Dialer
	Target Target
	// OpenSSL is the build testssl.sh runs, nil for ossl.Default.
	OpenSSL *ossl.Build

	seen seen
}

// seen is what testssl.sh notes from any handshake of a scan, in globals.
type seen struct {
	// sessionID: a ServerHello of TLS 1.2 or lower with a session ID, or an s_client handshake that got a
	// session ticket (OpenSSL then prints a Session-ID); testssl.sh's NO_SSL_SESSIONID=false.
	sessionID bool
	// timeReply is the last reply with a ServerHello to testssl.sh's own hello: parse_tls_serverhello sets
	// TLS_TIME from any (its guard tests the string "false"), the TLS 1.3 ones included.
	timeReply *Reply
	// exts is TLS_EXTENSIONS.
	exts extList
	// ticketReply is the first TLS 1.3 s_client handshake of get_server_certificate that got a session ticket
	// with a lifetime, ticketLifetime that lifetime (or one from a TLS 1.2 handshake).
	ticketReply    *Reply
	ticketLifetime int
	// certRequest12 and certRequest13 are the first replies of TLS 1.2 and lower and of TLS 1.3 with a
	// CertificateRequest.
	certRequest12, certRequest13 *Reply
	// spare is a TLS 1.3 ticket not used yet, for the early data test.
	spare *Ticket
	// sessionProto is run_server_defaults' sessticket_proto: the protocol of the handshake the lifetime came
	// from, or of the last successful handshake before.
	sessionProto uint16
	// pretest is determine_sizelimitbug's reply once sent, pretestList the TLS12_CIPHER list it offered.
	pretest     *Reply
	pretestList []uint16
	// limited: the pretest failed, so Ciphers offers its suites in bundles of at most 128.
	limited bool
}

// noteSessionProto records the protocol of a successful handshake of run_server_defaults while no session
// ticket lifetime is known.
// mark records the scan's OpenSSL in the model.
func (sc *Scan) mark(s *model.Server) {
	if s.OpenSSL == nil {
		s.OpenSSL = sc.ossl()
	}
}

func (sc *Scan) noteSessionProto(v uint16) {
	if sc.seen.ticketLifetime == 0 {
		sc.seen.sessionProto = v
	}
}

// send sends a hello to the target and notes what the reply shows.
func (sc *Scan) send(ctx context.Context, h ClientHello) (*Reply, error) {
	if bh, ok := h.(buildHello); ok {
		h = bh.withBuild(sc.ossl())
		if h.Record() == nil {
			return &Reply{}, nil // s_client found nothing to offer and didn't connect
		}
	}
	r, err := sc.D.Hello(ctx, sc.Target.Addr, h)
	if err != nil {
		return r, err
	}
	if r.OK() && r.Version >= 0x0300 && r.Version <= 0x0303 {
		sc.seen.sessionID = sc.seen.sessionID || len(r.SessionID) > 0
	}
	if _, own := h.(Hello); own && len(r.Random) == 32 {
		sc.seen.timeReply = r
	}
	sc.seen.sessionID = sc.seen.sessionID || len(r.Tickets) > 0
	if r.CertRequest {
		switch {
		case r.Version >= 0x0304 && sc.seen.certRequest13 == nil:
			sc.seen.certRequest13 = r
		case r.Version < 0x0304 && sc.seen.certRequest12 == nil:
			sc.seen.certRequest12 = r
		}
	}
	return r, nil
}

// socketHello sends testssl.sh's own hello (tls_sockets ... "ephemeralkey") with the SCSV appended.
func (sc *Scan) socketHello(ctx context.Context, p model.Protocol, suites []uint16) (*Reply, error) {
	list := append(append([]uint16{}, suites...), SCSVRenegotiation)
	return sc.send(ctx, Hello{Version: versionByte[p], Ciphers: list, Mode: "ephemeralkey", SNI: sc.Target.SNI})
}

// opensslHello sends what `openssl s_client -<p> -cipher <suites>` sends.
func (sc *Scan) opensslHello(ctx context.Context, p model.Protocol, suites []uint16) (*Reply, error) {
	return sc.send(ctx, OpenSSLHello{Version: versionByte[p], Ciphers: suites, SNI: sc.Target.SNI})
}

// hello offers suites with s_client's hello if testssl.sh's OpenSSL supports all of them and can speak p,
// else with testssl.sh's own.
func (sc *Scan) hello(ctx context.Context, p model.Protocol, suites []uint16) (*Reply, error) {
	if p != model.SSLv3 {
		all := true
		for _, c := range suites {
			all = all && sc.ossl().Supports(c)
		}
		if all {
			return sc.opensslHello(ctx, p, suites)
		}
	}
	return sc.socketHello(ctx, p, suites)
}

// picked returns the suite the server chose if it answered with protocol p and one of the suites offered.
func picked(r *Reply, p model.Protocol, offered []uint16) (uint16, bool) {
	if !r.OK() || r.Version != wireVersion[p] {
		return 0, false
	}
	for _, c := range offered {
		if c == r.Cipher {
			return c, true
		}
	}
	return 0, false
}

// maxSuites is the most cipher suites testssl.sh offers at a time to a server with the 128 cipher limit.
const maxSuites = 128

// errLimited: the server has the 128 cipher limit, found in the middle of a protocol's suites.
var errLimited = errors.New("128 cipher limit")

// bundles splits suites the way ciphers_by_strength and cipher_pref_check do for a server that can't take
// more than 128: as few bundles as that needs, all of the same size but the last.
func bundles(suites []uint16) [][]uint16 {
	n := len(suites)
	if n <= maxSuites {
		return [][]uint16{suites}
	}
	num := (n + maxSuites - 1) / maxSuites
	size := (n + num - 1) / num
	var out [][]uint16
	for i := 0; i < n; i += size {
		out = append(out, suites[i:min(i+size, n)])
	}
	return out
}

// pretest sends determine_sizelimitbug's hello, 11 suites that aren't in TLS12_CIPHER and then
// TLS12_CIPHER, 129 with the SCSV, unless the scan has sent it with the same list.
func (sc *Scan) pretest(ctx context.Context, list []uint16) (*Reply, error) {
	if sc.seen.pretest != nil && slices.Equal(list, sc.seen.pretestList) {
		return sc.seen.pretest, nil
	}
	r, err := sc.send(ctx, Hello{Version: VersionTLS12, Ciphers: append(append([]uint16{}, sizeLimitOverflow...),
		list...), SNI: sc.Target.SNI})
	if err != nil {
		return nil, err
	}
	sc.seen.pretest, sc.seen.pretestList = r, list
	return r, nil
}

// sizeLimited reports whether the pretest fails, as testssl.sh's SERVER_SIZE_LIMIT_BUG.
func sizeLimited(r *Reply) bool { return !(r.OK() && r.Version == 0x0303) }

type sendFunc func(context.Context, model.Protocol, []uint16) (*Reply, error)

// eliminate is eliminate for Ciphers, which knows of the 128 cipher limit: testssl.sh never offers a server
// with the limit more than 128 suites at a time (ciphers_by_strength never offers more to any server), so
// once the scan knows of the limit the suites go in bundles. Until then a hello of more than 128 suites
// that gets no answer at all, neither a ServerHello nor an alert, sends the pretest (with TLS12_CIPHER:
// the TLS 1.2 suites aren't known yet), and if that fails too, the protocol has to start over in bundles
// (errLimited). The pretest is sent anyway when TLS 1.2 is offered, so a server that just closes on a long
// hello costs nothing more.
func (sc *Scan) eliminate(ctx context.Context, p model.Protocol, suites []uint16, send sendFunc, reject func(*Reply)) ([]found, error) {
	if sc.seen.limited {
		var out []found
		for _, b := range bundles(suites) {
			f, err := eliminate(ctx, p, b, send, reject)
			out = append(out, f...)
			if err != nil {
				return out, err
			}
		}
		return out, nil
	}
	watch := func(ctx context.Context, p model.Protocol, list []uint16) (*Reply, error) {
		r, err := send(ctx, p, list)
		if err != nil || len(list) <= maxSuites || r.OK() || r.Alert >= 0 {
			return r, err
		}
		tlsDataLists()
		pre, err := sc.pretest(ctx, tls12Ciphers)
		if err != nil {
			return r, err
		}
		if sizeLimited(pre) {
			sc.seen.limited = true
			return r, errLimited
		}
		return r, nil
	}
	return eliminate(ctx, p, suites, watch, reject)
}

type found struct {
	code   uint16
	reply  *Reply
	socket bool // found with testssl.sh's own hello
}

// eliminate offers the suites with send, takes the server's pick, removes it and repeats until the server
// picks none of them. reject receives every reply without a pick.
func eliminate(ctx context.Context, p model.Protocol, suites []uint16, send sendFunc, reject func(*Reply)) ([]found, error) {
	remaining := append([]uint16{}, suites...)
	var out []found
	for len(remaining) > 0 {
		r, err := send(ctx, p, remaining)
		if err != nil {
			return out, err
		}
		c, ok := picked(r, p, remaining)
		if !ok {
			reject(r)
			break
		}
		out = append(out, found{code: c, reply: r})
		for i, x := range remaining {
			if x == c {
				remaining = append(remaining[:i:i], remaining[i+1:]...)
				break
			}
		}
	}
	return out, nil
}

// Ciphers measures protocols, cipher suites and cipher order the way testssl.sh's run_server_preference
// lists them. For each protocol: offer the suites testssl.sh's OpenSSL supports with s_client's hello, take
// the server's pick, remove it and repeat; then the same with testssl.sh's own hello for all suites not
// found. The handshakes also decide whether a protocol is offered.
//
// The key exchange of a suite is that of the handshake that found it, as in testssl.sh. With a server
// cipher order, cipher_pref_check lists the order again with its own hello when that found any suite, and
// then the key exchange of every suite comes from those handshakes; so does this.
//
// testssl.sh decides the cipher order twice: once for TLS 1.3 and once for everything below, applied to
// every protocol below TLS 1.3. Offering the suites found in reverse shows whether the server or the
// client chooses; with a single suite both picks are the same, which testssl.sh takes for a server order.
// Per protocol, a hello with the first ChaCha20 suite before the server's first other suite shows whether
// ChaCha20 is prioritized for clients that prefer it.
//
// A server with the 128 cipher limit gets its suites in bundles of at most 128 once the scan knows of the
// limit (Scan.eliminate), as testssl.sh never offers it more at a time either.
func (sc *Scan) Ciphers(ctx context.Context, s *model.Server) error {
	sc.mark(s)
	if s.Protocols == nil {
		s.Protocols = map[model.Protocol]model.Offer{}
	}
	if s.Order == nil {
		s.Order = map[model.Protocol]model.CipherOrder{}
	}
	if err := sc.sslv2(ctx, s); err != nil {
		return err
	}
	all := map[model.Protocol][]found{}
	anySocket := map[model.Protocol]bool{}
	for _, p := range []model.Protocol{model.TLS13, model.TLS12, model.TLS11, model.TLS10, model.SSLv3} {
		got, bySocket, downgraded, err := sc.enumerate(ctx, p)
		if errors.Is(err, errLimited) {
			got, bySocket, downgraded, err = sc.enumerate(ctx, p) // again, in bundles
		}
		if err != nil {
			return err
		}
		if len(got) == 0 {
			s.Protocols[p] = model.NotOffered
			if p == model.TLS12 {
				s.TLS12 = model.TLS12NotOffered
				if downgraded {
					s.TLS12 = model.TLS12Downgraded
				}
			}
			continue
		}
		s.Protocols[p] = model.Offered
		all[p], anySocket[p] = got, bySocket
	}

	// the order of TLS 1.3, and of the highest protocol below, which stands for all below
	serverOrder := map[bool]bool{}
	for _, tls13 := range []bool{true, false} {
		for _, p := range []model.Protocol{model.TLS13, model.TLS12, model.TLS11, model.TLS10, model.SSLv3} {
			if (p == model.TLS13) != tls13 || all[p] == nil {
				continue
			}
			server, err := sc.serverChooses(ctx, p, all[p])
			if err != nil {
				return err
			}
			serverOrder[tls13] = server
			break
		}
	}
	for _, p := range []model.Protocol{model.TLS13, model.TLS12, model.TLS11, model.TLS10, model.SSLv3} {
		got := all[p]
		if got == nil {
			continue
		}
		switch {
		case !serverOrder[p == model.TLS13] && p == model.TLS13 && tls13Only(s):
			// run_server_preference has no second cipher (cipher2) to tell, so ciphers_by_strength lists them
			// by strength without a cipher_order finding
			s.Order[p] = model.OrderUnknown
		case !serverOrder[p == model.TLS13]:
			s.Order[p] = model.OrderClient
		default:
			var err error
			// the server's order is the order the server picked them in, which the two phases mix up
			if got, err = sc.serverOrder(ctx, p, got, anySocket[p]); err != nil {
				return err
			}
			chacha, err := sc.prioritizesChaCha(ctx, p, codes(got))
			if err != nil {
				return err
			}
			s.Order[p] = model.OrderServer
			if chacha {
				s.Order[p] = model.OrderServerChaCha
			}
		}
		for _, f := range got {
			oc := model.OfferedCipher{Protocol: p, Code: ciphers.CodeOf([]byte{byte(f.code >> 8), byte(f.code)})}
			oc.KxAlgo, oc.KxBits = f.reply.Kx()
			s.Ciphers = append(s.Ciphers, oc)
		}
	}
	return nil
}

// enumerate finds the suites of one protocol: first those testssl.sh's OpenSSL supports with s_client's
// hello, then all others with testssl.sh's own hello. downgraded: the server answered with a lower
// protocol.
func (sc *Scan) enumerate(ctx context.Context, p model.Protocol) (got []found, bySocket, downgraded bool, err error) {
	cands := candidates(p)
	var ossl []uint16
	if p != model.SSLv3 {
		for _, c := range cands {
			if sc.ossl().Supports(c) {
				ossl = append(ossl, c)
			}
		}
	}
	reject := func(r *Reply) {
		if r.OK() && r.Version < wireVersion[p] {
			downgraded = true
		}
	}
	if got, err = sc.eliminate(ctx, p, ossl, sc.opensslHello, reject); err != nil {
		return nil, false, false, err
	}
	var rest []uint16
	for _, c := range cands {
		if !hasCode(got, c) {
			rest = append(rest, c)
		}
	}
	more, err := sc.eliminate(ctx, p, rest, sc.socketHello, reject)
	if err != nil {
		return nil, false, false, err
	}
	for i := range more {
		more[i].socket = true
	}
	return append(got, more...), len(more) > 0, downgraded, nil
}

func hasCode(fs []found, c uint16) bool {
	for _, f := range fs {
		if f.code == c {
			return true
		}
	}
	return false
}

func codes(fs []found) []uint16 {
	out := make([]uint16, len(fs))
	for i, f := range fs {
		out[i] = f.code
	}
	return out
}

// serverOrder sorts the suites found into the server's order. Found by s_client only, they already are
// (ChaCha20 suites were offered last). Otherwise testssl.sh lists the order again with its own hello, and
// the key exchange of every suite comes from those handshakes.
func (sc *Scan) serverOrder(ctx context.Context, p model.Protocol, got []found, anySocket bool) ([]found, error) {
	if !anySocket {
		return got, nil
	}
	var plain, chacha []uint16
	for _, c := range codes(got) {
		if isChaCha(c) {
			chacha = append(chacha, c)
		} else {
			plain = append(plain, c)
		}
	}
	redo, err := eliminate(ctx, p, append(plain, chacha...), sc.socketHello, func(*Reply) {})
	if err != nil {
		return nil, err
	}
	for i := range redo {
		redo[i].socket = true
	}
	// suites the second pass didn't find keep their place at the end
	for _, f := range got {
		if !hasCode(redo, f.code) {
			redo = append(redo, f)
		}
	}
	return redo, nil
}

// serverChooses reports whether the server picks the cipher suite: offered in reverse, the suites found
// don't give the client's first choice. A single suite counts as a server choice, as in testssl.sh.
func (sc *Scan) serverChooses(ctx context.Context, p model.Protocol, got []found) (bool, error) {
	if p == model.TLS13 {
		return sc.tls13Order(ctx)
	}
	list := codes(got)
	if p != model.TLS13 {
		// run_server_preference's list_fwd and list_reverse have no ChaCha20 suite, so a server that puts
		// ChaCha20 first when the client does (prioritize_chacha) still shows its order
		var noChaCha []uint16
		for _, c := range list {
			if !isChaCha(c) {
				noChaCha = append(noChaCha, c)
			}
		}
		list = noChaCha
	}
	if len(list) < 2 {
		return true, nil
	}
	reversed := make([]uint16, len(list))
	for i, c := range list {
		reversed[len(list)-1-i] = c
	}
	r, err := sc.hello(ctx, p, reversed)
	if err != nil {
		return false, err
	}
	c, ok := picked(r, p, reversed)
	return !ok || c != reversed[0], nil
}

// run_server_preference's TLS 1.3 hellos (#1163): the same suites in opposite orders, each starting with
// suites few servers have, so a server that puts ChaCha20 first only when the client does (prioritize_chacha)
// still shows its order. The server has an order when it picks the same suite from both.
var (
	tls13OrderFwd = []uint16{0xc0b5, 0xc0b4, 0x1305, 0x1304, 0x1303, 0x1302, 0x1301, 0x00c7, 0x00c6, SCSVRenegotiation}
	tls13OrderRev = []uint16{0x00c6, 0x00c7, 0x1301, 0x1302, 0x1303, 0x1304, 0x1305, 0xc0b4, 0xc0b5, SCSVRenegotiation}
)

func (sc *Scan) tls13Order(ctx context.Context) (bool, error) {
	var chosen [2]uint16
	for i, list := range [][]uint16{tls13OrderFwd, tls13OrderRev} {
		r, err := sc.send(ctx, Hello{Version: VersionTLS13, Ciphers: list, SNI: sc.Target.SNI})
		if err != nil {
			return false, err
		}
		if r.OK() && r.Version == 0x0304 {
			chosen[i] = r.Cipher
		}
	}
	return chosen[0] == chosen[1], nil
}

// prioritizesChaCha offers the first ChaCha20 suite after the first other suite of the server's order,
// ChaCha20 first (cipher_pref_check's prioritize_chacha).
func (sc *Scan) prioritizesChaCha(ctx context.Context, p model.Protocol, order []uint16) (bool, error) {
	var first, chacha uint16
	for _, c := range order {
		switch {
		case first == 0 && !isChaCha(c):
			first = c
		case first != 0 && isChaCha(c):
			chacha = c
		}
		if chacha != 0 {
			break
		}
	}
	if first == 0 || chacha == 0 {
		return false, nil
	}
	r, err := sc.hello(ctx, p, []uint16{chacha, first})
	if err != nil {
		return false, err
	}
	c, ok := picked(r, p, []uint16{chacha, first})
	return ok && c == chacha, nil
}

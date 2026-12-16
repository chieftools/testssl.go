// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package probe

import (
	"context"
	"encoding/binary"
	"slices"
	"strings"

	"github.com/chieftools/testssl.go/internal/model"
	"github.com/chieftools/testssl.go/internal/protocols"
)

// Protocols measures what run_protocols, run_npn, run_alpn and determine_sizelimitbug find beyond the
// protocols and suites Ciphers found:
//
//   - the 128 cipher limit: testssl.sh's TLS 1.2 hello with 129 suites (or Ciphers' reply to it), whose
//     reply also shows the NPN protocols, which run_npn asks s_client for;
//   - for each protocol the server doesn't offer, how it answers testssl.sh's hello for it: an alert, or a
//     ServerHello of another version (run_protocols tells a downgrade from a failure);
//   - the TLS 1.3 drafts besides the final version, with run_protocols' two hellos;
//   - NPN, from the pretest's reply where it had one;
//   - ALPN: run_alpn's s_client offers each of 13 protocols alone; testssl.go offers all that are left
//     until the server selects none, one handshake per protocol it has and one more.
//
// It needs Ciphers. QUIC, which needs the service, is Scan.QUIC.
func (sc *Scan) Protocols(ctx context.Context, s *model.Server) error {
	sc.mark(s)
	tlsDataLists()
	var npn *Reply
	if s.Offers(model.TLS12) {
		// Ciphers has sent it already if a long hello went unanswered
		r, err := sc.pretest(ctx, tls12List(s))
		if err != nil {
			return err
		}
		s.SizeLimitBug = sizeLimited(r)
		if !s.SizeLimitBug {
			npn = r
		}
	}

	if err := sc.downgrades(ctx, s); err != nil {
		return err
	}
	if s.Offers(model.TLS13) {
		versions, err := sc.tls13Versions(ctx)
		if err != nil {
			return err
		}
		s.TLS13Versions = versions
	}

	tls13Only := s.Offers(model.TLS13) && !s.Offers(model.TLS12) && !s.Offers(model.TLS11) && !s.Offers(model.TLS10) &&
		!s.Offers(model.SSLv3)
	if s.StartTLS {
		return nil
	}
	if !tls13Only {
		if npn == nil {
			// run_npn without s_client's -nextprotoneg: tls_sockets "03" "$TLS12_CIPHER" "all"
			r, err := sc.send(ctx, Hello{Version: VersionTLS12, Ciphers: tls12List(s), Mode: "all", SNI: sc.Target.SNI})
			if err != nil {
				return err
			}
			npn = r
		}
		if npn.OK() {
			s.NPN = strings.Join(npn.NPN(), ", ")
		}
	}
	return sc.alpn(ctx, s)
}

// sizeLimitOverflow is determine_sizelimitbug's overflow_cipher, 11 suites not in TLS12_CIPHER.
var sizeLimitOverflow = []uint16{0xc086, 0xc088, 0xc08a, 0xc08c, 0xc08e, 0xc090, 0xc092, 0xfeff, 0xffe0, 0x001e, 0x0022}

// tls12List is TLS12_CIPHER after determine_optimal_sockets_params: the first of the three lists of which
// the server accepts a suite with TLS 1.2.
func tls12List(s *model.Server) []uint16 {
	for _, l := range [][]uint16{tls12Ciphers, tls12Ciphers2nd, tls12Ciphers3rd} {
		if serverAccepts(s, model.TLS12, l) {
			return l
		}
	}
	return tls12Ciphers
}

// tls12Offered is TLS12_CIPHER_OFFERED, the suite the server picks from TLS12_CIPHER, 0 if none.
func tls12Offered(s *model.Server) uint16 {
	list := tls12List(s)
	accepted := s.CiphersFor(model.TLS12)
	code := func(oc model.OfferedCipher) uint16 { return hexCode(oc.Code) }
	switch s.Order[model.TLS12] {
	case model.OrderServer, model.OrderServerChaCha:
		if s.Order[model.TLS12] == model.OrderServerChaCha {
			// ChaCha20 wins when it is the client's favourite of the suites both have
			for _, c := range list {
				if slices.ContainsFunc(accepted, func(oc model.OfferedCipher) bool { return code(oc) == c }) {
					if isChaCha(c) {
						return c
					}
					break
				}
			}
		}
		for _, oc := range accepted {
			if slices.Contains(list, code(oc)) {
				return code(oc)
			}
		}
	default:
		for _, c := range list {
			if slices.ContainsFunc(accepted, func(oc model.OfferedCipher) bool { return code(oc) == c }) {
				return c
			}
		}
	}
	return 0
}

// downgrades records, for each protocol the server doesn't offer, the version of the ServerHello it answers
// run_protocols' hello for it with.
func (sc *Scan) downgrades(ctx context.Context, s *model.Server) error {
	s.DowngradedTo = map[model.Protocol]uint16{}
	for _, p := range []model.Protocol{model.SSLv3, model.TLS10, model.TLS11, model.TLS12, model.TLS13} {
		if s.Offers(p) {
			continue
		}
		h := Hello{Version: versionByte[p], Ciphers: tlsCiphers, SNI: sc.Target.SNI}
		switch p {
		case model.TLS12:
			h.Ciphers = tls12List(s)
		case model.TLS13:
			h.Ciphers = append([]uint16{}, tls13Ciphers...)
			if c := tls12Offered(s); c != 0 {
				h.Ciphers = append(h.Ciphers, c, SCSVRenegotiation)
			} else {
				h.Ciphers = append(h.Ciphers, tlsCiphers...)
			}
		}
		r, err := sc.send(ctx, h)
		if err != nil {
			return err
		}
		if r.OK() && r.Version != wireVersion[p] {
			s.DowngradedTo[p] = r.Version
		}
	}
	return nil
}

// tls13Versions are the TLS 1.3 versions of a server that offers TLS 1.3: the final one, which the
// enumeration found (testssl.sh starts from the highest version determine_optimal_sockets_params found; all
// TLS 1.3 servers of the corpus have the final one), and the drafts run_protocols finds with hellos
// offering only versions not found yet, as long as the server picks one of them: first drafts 18 to 22
// (key shares in extension 40), then 23 to 28 and the final one.
func (sc *Scan) tls13Versions(ctx context.Context) ([]uint16, error) {
	found := []uint16{0x0304}
	for _, round := range []struct {
		versions []uint16
		ext      uint16
	}{
		{[]uint16{0x7f16, 0x7f15, 0x7f14, 0x7f13, 0x7f12}, 0x0028},
		{[]uint16{0x7f1c, 0x7f1b, 0x7f1a, 0x7f19, 0x7f18, 0x7f17, 0x0304}, 0x0033},
	} {
		for {
			var vers []byte
			for _, v := range round.versions {
				if !slices.Contains(found, v) {
					vers = binary.BigEndian.AppendUint16(vers, v)
				}
			}
			if len(vers) == 0 {
				break
			}
			r, err := sc.send(ctx, Hello{Version: VersionTLS13, Ciphers: tls13Ciphers, KeyShareExt: round.ext,
				Extra: extension(0x002b, append([]byte{byte(len(vers))}, vers...)), SNI: sc.Target.SNI})
			if err != nil {
				return nil, err
			}
			got := r.Draft
			if got == 0 && r.Version == 0x0304 {
				got = 0x0304
			}
			if !r.OK() || !slices.Contains(round.versions, got) || slices.Contains(found, got) {
				break // testssl.sh would ask again for ever where the server picks another version
			}
			found = append(found, got)
		}
	}
	return found, nil
}

// alpn finds the protocols of ALPN_PROTOs the server selects. run_alpn offers each alone with s_client;
// offering all that are left finds the same ones, as a server selects one of those it has.
func (sc *Scan) alpn(ctx context.Context, s *model.Server) error {
	left := append([]string{}, protocols.ALPNProtocols...)
	got := map[string]bool{}
	for len(left) > 0 {
		h := sc.plainHello()
		h.ALPN, h.Decrypt = left, true
		r, err := sc.send(ctx, h)
		if err != nil {
			return err
		}
		i := slices.Index(left, r.ALPN())
		if i < 0 {
			break
		}
		got[left[i]] = true
		left = slices.Delete(left, i, i+1)
	}
	s.ALPN = nil
	for _, p := range protocols.ALPNProtocols {
		if got[p] {
			s.ALPN = append(s.ALPN, p)
		}
	}
	return nil
}

// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package probe

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"github.com/chieftools/testssl.go/internal/ciphers"
	"github.com/chieftools/testssl.go/internal/clientsim"
	"github.com/chieftools/testssl.go/internal/model"
)

// run_client_simulation replays the recorded ClientHello of each simulated client (client_simulation_sockets)
// and shows what the server picked. ClientSim replays only as many as clientsim.Simulate needs: the others
// follow from clients that offered the same.

// rawHello is a ClientHello sent as recorded.
type rawHello []byte

func (h rawHello) Record() []byte { return h }

// ClientSim simulates the clients run_client_simulation simulates for the server's service.
func (sc *Scan) ClientSim(ctx context.Context, s *model.Server) (handshakes int, err error) {
	answers, n, err := clientsim.Simulate(clientsim.Clients(s.Service), s, func(c clientsim.Client) (clientsim.Answer, error) {
		return sc.replayClient(ctx, c)
	})
	if err != nil {
		return n, err
	}
	s.ClientSims = answers
	return n, nil
}

func (sc *Scan) replayClient(ctx context.Context, c clientsim.Client) (clientsim.Answer, error) {
	rec, err := hex.DecodeString(c.HandshakeHex)
	if err != nil || len(rec) < 5 || rec[0] != 0x16 {
		return clientsim.Answer{}, fmt.Errorf("probe: client %s: no TLS ClientHello record", c.Short)
	}
	rec, err = simHello(rec, sc.Target.SNI)
	if err != nil {
		return clientsim.Answer{}, fmt.Errorf("probe: client %s: %w", c.Short, err)
	}
	r, err := sc.D.Hello(ctx, sc.Target.Addr, rawHello(rec))
	if err != nil {
		return clientsim.Answer{}, err
	}
	return simAnswer(c, r), nil
}

// simAnswer reads what parse_tls_serverhello writes of a reply: the protocol, the cipher (which has to be
// one the client offered) and the "Server Temp Key".
func simAnswer(c clientsim.Client, r *Reply) clientsim.Answer {
	if !r.OK() {
		return clientsim.Answer{}
	}
	h, err := clientsim.ParseHello(c.HandshakeHex)
	code := ciphers.CodeOf([]byte{byte(r.Cipher >> 8), byte(r.Cipher)})
	if err != nil || !slices.Contains(h.Ciphers, code) {
		return clientsim.Answer{}
	}
	a := clientsim.Answer{Connects: true, Version: r.Version, Cipher: code}
	cipher, _ := ciphers.ByCode(code)
	switch {
	case r.Version >= 0x0304 || r.Group != 0 && cipher != nil && strings.HasPrefix(cipher.Kx, "ECDH"):
		a.Kx, _ = clientsim.KxOf(r.Version, r.Group)
	case r.DHBits > 0:
		// DH parameters of an RFC 7919 group get its name
		a.Kx = clientsim.Kx{Kind: "DH", Bits: r.DHBits, Group: rfc7919Group(r.DHPrime)}
	}
	return a
}

// simHello is modify_clienthello for a first ClientHello: the server name extension is replaced by one
// for the target, or dropped without SNI. A hello without one is sent as recorded.
func simHello(rec []byte, sni string) ([]byte, error) {
	if len(rec) < 5+4+2+32+1 {
		return nil, fmt.Errorf("short hello")
	}
	body := rec[9:]
	p := 2 + 32
	p += 1 + int(body[p])
	if p+2 > len(body) {
		return nil, fmt.Errorf("short hello")
	}
	p += 2 + int(binary.BigEndian.Uint16(body[p:]))
	if p+1 > len(body) {
		return nil, fmt.Errorf("short hello")
	}
	p += 1 + int(body[p])
	if p+2 > len(body) {
		return rec, nil // no extensions
	}
	head, exts := body[:p], body[p+2:]
	var out []byte
	found := false
	for len(exts) >= 4 {
		t := binary.BigEndian.Uint16(exts)
		n := int(binary.BigEndian.Uint16(exts[2:]))
		if 4+n > len(exts) {
			return nil, fmt.Errorf("malformed extensions")
		}
		if t == 0x0000 {
			found = true
			if sni != "" {
				name := []byte(sni)
				entry := append([]byte{0x00}, append(u16(len(name)), name...)...)
				out = append(out, extension(0x0000, append(u16(len(entry)), entry...))...)
			}
		} else {
			out = append(out, exts[:4+n]...)
		}
		exts = exts[4+n:]
	}
	if !found {
		return rec, nil
	}
	nb := append(append(append([]byte{}, head...), u16(len(out))...), out...)
	msg := append([]byte{0x01, 0, byte(len(nb) >> 8), byte(len(nb))}, nb...)
	return append([]byte{0x16, rec[1], rec[2], byte(len(msg) >> 8), byte(len(msg))}, msg...), nil
}

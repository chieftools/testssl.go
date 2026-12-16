// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package probe

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/big"
	"net"
	"strings"
	"time"

	"github.com/chieftools/testssl.go/internal/ciphers"
	"github.com/chieftools/testssl.go/internal/model"
	"github.com/chieftools/testssl.go/internal/ossl"
)

// run_robot sends, on a handshake with testssl.sh's own hello of RSA key transport suites, a
// ClientKeyExchange whose premaster secret is padded correctly or wrongly in four ways, and compares the
// server's answers: a server that answers differently is an oracle. Iteration 0 sends a ChangeCipherSpec
// and a fixed Finished after it; iteration 1, when 0 found nothing, only the ClientKeyExchange.

const (
	// robotTimeout is ROBOT_TIMEOUT, sockread's wait for an answer; wait_kill's ps calls stretch its tenths a
	// little. With testssl.sh's default of 1 s its 2 s adjustment and its rerun with 8 s never happen.
	robotTimeout = 1100 * time.Millisecond
	// robotConversionLine is the $LINENO - 10 of run_robot's "Conversion of public key failed" finding, in
	// upstream/testssl.sh.
	robotConversionLine = 21317
	robotTimedOut       = "Timeout waiting for alert"
)

var (
	// robotAESList is aes_gcm_cbc_cipherlist, robotAllList cipherlist of run_robot.
	robotAESList = []uint16{0x009d, 0x009c, 0x003d, 0x0035, 0x003c, 0x002f}
	robotAllList = []uint16{0x009d, 0xc0a1, 0xc09d, 0x003d, 0x0035, 0x00c0, 0x0084, 0xc03d, 0xc051, 0xc07b, 0xff00,
		0xff01, 0xff02, 0xff03, 0xc0a0, 0xc09c, 0x009c, 0x003c, 0x002f, 0x00ba, 0x0096, 0x0041, 0x0007, 0xc03c, 0xc050,
		0xc07a, 0x0005, 0x0004, 0x000a, 0xfeff, 0xffe0, 0x0062, 0x0009, 0x0061, 0xfefe, 0xffe1, 0x0064, 0x0060, 0x0008,
		0x0006, 0x0003, 0x003b, 0x0002, 0x0001}
	// robotPMS is rnd_pms, the premaster secret after the version.
	robotPMS, _ = hex.DecodeString("aa112233445566778899112233445566778899112233445566778899112233445566778899112233445566778899")
	// robotFinished is the body of the arbitrary Finished record.
	robotFinished, _ = hex.DecodeString("00406e496568004679fd5a57dc3eefb2d2ace08c542d5f0087dbb6e3772c9d882738987dcd7eacdd5d72be240d2036140e9451dea0b6c75628d8a1cb24b903d07c50")
)

// robotCiphers is what run_robot offers and with which protocol: the AES suites when the server takes one
// of them (its first handshake), otherwise all, without those of TLS 1.2 below it
// (strip_inconsistent_ciphers). accepts says whether the server takes a suite of a list with a protocol.
func robotCiphers(s *model.Server, accepts func(p model.Protocol, list []uint16) bool) (version byte, list []uint16) {
	p := model.SSLv3
	for _, q := range []model.Protocol{model.TLS12, model.TLS11, model.TLS10, model.SSLv3} {
		if s.Offers(q) {
			p = q
			break
		}
	}
	version = versionByte[p]
	if accepts(p, robotAESList) {
		return version, robotAESList
	}
	if p == model.TLS12 {
		return version, robotAllList
	}
	for _, c := range robotAllList {
		if !tls12OnlySuite(c) {
			list = append(list, c)
		}
	}
	return version, list
}

// serverAccepts reports whether the server accepts one of the suites with protocol p.
func serverAccepts(s *model.Server, p model.Protocol, list []uint16) bool {
	for _, c := range s.Ciphers {
		if c.Protocol != p {
			continue
		}
		for _, l := range list {
			if c.Code == ciphers.CodeOf([]byte{byte(l >> 8), byte(l)}) {
				return true
			}
		}
	}
	return false
}

// tls12OnlySuite is what strip_inconsistent_ciphers removes from a hello below TLS 1.2 (and the TLS 1.3
// suites, which it removes below TLS 1.3).
func tls12OnlySuite(c uint16) bool {
	in := func(lo, hi uint16) bool { return c >= lo && c <= hi }
	switch {
	case in(0x1301, 0x1307), c == 0x00c6, c == 0x00c7, c == 0xc0b4, c == 0xc0b5, in(0xc103, 0xc106):
		return true
	case in(0x003b, 0x0040), in(0x0067, 0x006d), in(0x009c, 0x00af), in(0x00c0, 0x00c5), in(0x16b7, 0x16ba),
		in(0xc023, 0xc032), c == 0xc037, c == 0xc038, in(0xc03a, 0xc0af), in(0xcc13, 0xcc15), in(0xcca8, 0xccae):
		return true
	}
	return false
}

// robotHello is a test of run_robot: tls_sockets with process_full "all", then the ClientKeyExchange.
type robotHello struct {
	Hello
	testnum int
	ccs     bool
	wait    time.Duration
	out     *robotAnswer
}

// robotAnswer is what a test gives: response[testnum], or a finding that ends the check.
type robotAnswer struct {
	response string
	stop     *model.Verdict
}

func (h robotHello) withBuild(b *ossl.Build) ClientHello {
	h.Hello = h.Hello.withBuild(b).(Hello)
	return h
}

func (sc *Scan) robot(ctx context.Context, s *model.Server) (model.Verdict, error) {
	version, list := robotCiphers(s, func(p model.Protocol, list []uint16) bool { return serverAccepts(s, p, list) })
	ciphers := append(append([]uint16{}, list...), 0x00ff)
	test := func(testnum int, ccs bool, wait time.Duration) (robotAnswer, error) {
		out := &robotAnswer{response: ""} // a failed handshake: the server closed the connection
		h := robotHello{Hello: Hello{Version: version, Ciphers: ciphers, Mode: "all", SNI: sc.Target.SNI},
			testnum: testnum, ccs: ccs, wait: wait, out: out}
		if _, err := sc.send(ctx, h); err != nil {
			return robotAnswer{}, err
		}
		return *out, nil
	}
	return robotRun(test)
}

// robotRun is run_robot's loop over iterations and tests, with test making one.
func robotRun(test func(testnum int, ccs bool, wait time.Duration) (robotAnswer, error)) (model.Verdict, error) {
	vulnerable, ccs := false, true
	wait := robotTimeout
	var response [5]string
	for iteration := 0; iteration < 3; iteration++ {
		if iteration == 1 {
			if vulnerable {
				continue
			}
			ccs = false
		} else if iteration == 2 {
			vulnerable = false
		}
		for i := range response {
			response[i] = "untested"
		}
		for testnum := 0; testnum < 5; testnum++ {
			a, err := test(testnum, ccs, wait)
			if err != nil {
				return model.Verdict{}, err
			}
			if a.stop != nil {
				return *a.stop, nil
			}
			response[testnum] = a.response
			if iteration != 2 {
				for i := 1; i <= testnum; i++ {
					if response[i] != response[i-1] && (response[i] == robotTimedOut || response[i-1] == robotTimedOut) {
						vulnerable = true
						break
					}
				}
				if vulnerable {
					break
				}
			}
			if testnum == 2 && response[1] != response[2] {
				break
			}
			if testnum == 3 && (response[2] != response[3] || response[0] != response[1]) {
				break
			}
		}
		if response[0] != response[1] || response[1] != response[2] || response[2] != response[3] || response[3] != response[4] {
			vulnerable = true
			if wait == robotTimeout {
				break // the rerun with a longer wait needs a measured one, which testssl.sh's default rules out
			}
			timedOut := false
			for _, r := range response {
				timedOut = timedOut || r == robotTimedOut
			}
			if !timedOut {
				break
			}
			wait = 8 * time.Second
		}
		if !vulnerable && iteration == 1 {
			break
		}
	}
	switch {
	case !vulnerable:
		return model.Verdict{Severity: "OK", Finding: "not vulnerable"}, nil
	case response[1] == response[2] && response[2] == response[3]:
		return model.Verdict{Severity: "MEDIUM", Finding: "VULNERABLE, but the attack would take too long"}, nil
	default:
		return model.Verdict{Severity: "CRITICAL", Finding: "VULNERABLE"}, nil
	}
}

// complete12 sends the test's ClientKeyExchange (and ChangeCipherSpec and Finished) on the handshake
// whose server flight r holds, and reads the answer as sockread does: one read, as lowercase hex cut
// at its first letter, an alert cut to its record.
func (h robotHello) complete12(c net.Conn, r *Reply, ch []byte) {
	stop := func() {
		h.out.stop = &model.Verdict{Severity: "WARN",
			Finding: fmt.Sprintf("Conversion of public key failed around line %d ", robotConversionLine)}
	}
	if len(r.Certs) == 0 {
		stop()
		return
	}
	cert, err := x509.ParseCertificate(r.Certs[0])
	if err != nil {
		stop()
		return
	}
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		stop()
		return
	}
	enc, ok := robotEncrypt(pub, robotPadded(h.testnum, (pub.N.BitLen()+7)/8, r.Version))
	if !ok {
		stop()
		return
	}
	v := byte(r.Version >> 8)
	vl := byte(r.Version)
	msg := []byte{0x16, v, vl}
	msg = binary.BigEndian.AppendUint16(msg, uint16(len(enc)+6))
	msg = append(msg, 0x10, 0, byte((len(enc)+2)>>8), byte(len(enc)+2))
	msg = binary.BigEndian.AppendUint16(msg, uint16(len(enc)))
	msg = append(msg, enc...)
	if h.ccs {
		msg = append(msg, 0x14, v, vl, 0x00, 0x01, 0x01, 0x16, v, vl)
		msg = append(msg, robotFinished...)
	}
	if _, err := c.Write(msg); err != nil {
		return
	}
	reply, timedOut := readChunk(c, 32768, h.wait)
	if timedOut {
		h.out.response = robotTimedOut
		return
	}
	h.out.response = robotResponse(reply)
}

// robotResponse is ${resp%%[!0-9A-F]*} of hexdump's lowercase hex, an alert of length 2 cut to 14 digits.
func robotResponse(reply []byte) string {
	s := hex.EncodeToString(reply)
	if i := strings.IndexAny(s, "abcdef"); i >= 0 {
		s = s[:i]
	}
	if len(s) >= 12 && s[:2] == "15" && s[10:12] == "02" {
		s = s[:min(14, len(s))]
	}
	return s
}

// robotPadded is padded_pms of a test for a key of n bytes: "00 02 <random> 00 <version> <secret>",
// correct for test 0, wrong in four ways for the others. The random part is "abcd" repeated.
func robotPadded(testnum, n int, version uint16) []byte {
	pad := make([]byte, max(n-51, 0))
	for i := range pad {
		pad[i] = []byte{0xab, 0xcd}[i%2]
	}
	ver := []byte{byte(version >> 8), byte(version)}
	var b []byte
	switch testnum {
	case 0:
		b = append(append(append(append([]byte{0x00, 0x02}, pad...), 0x00), ver...), robotPMS...)
	case 1: // wrong first two bytes
		b = append(append(append(append([]byte{0x41, 0x17}, pad...), 0x00), ver...), robotPMS...)
	case 2: // 0x00 on a wrong position
		b = append(append(append(append([]byte{0x00, 0x02}, pad...), 0x11), robotPMS...), 0x00, 0x11)
	case 3: // no 0x00 in the middle
		b = append(append(append([]byte{0x00, 0x02}, pad...), 0x11, 0x11, 0x11), robotPMS...)
	case 4: // wrong version number
		b = append(append(append([]byte{0x00, 0x02}, pad...), 0x00, 0x02, 0x02), robotPMS...)
	}
	return b
}

// robotEncrypt is `pkeyutl -encrypt -pkeyopt rsa_padding_mode:none`: raw RSA, as long as the modulus;
// it fails for a message of another length or not below the modulus.
func robotEncrypt(pub *rsa.PublicKey, m []byte) ([]byte, bool) {
	k := (pub.N.BitLen() + 7) / 8
	x := new(big.Int).SetBytes(m)
	if len(m) != k || x.Cmp(pub.N) >= 0 {
		return nil, false
	}
	c := new(big.Int).Exp(x, big.NewInt(int64(pub.E)), pub.N)
	return c.FillBytes(make([]byte, k)), true
}

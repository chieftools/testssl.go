// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package probe

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"math/big"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/chieftools/testssl.go/internal/ciphers"
	"github.com/chieftools/testssl.go/internal/model"
)

func TestRobotPadded(t *testing.T) {
	const n = 256 // 2048-bit key
	for testnum := 0; testnum < 5; testnum++ {
		m := robotPadded(testnum, n, 0x0303)
		if len(m) != n {
			t.Fatalf("test %d: %d bytes", testnum, len(m))
		}
		if !bytes.Equal(m[2:6], []byte{0xab, 0xcd, 0xab, 0xcd}) || !bytes.Contains(m, robotPMS) {
			t.Errorf("test %d: %x", testnum, m)
		}
	}
	tail := func(testnum int) []byte { m := robotPadded(testnum, n, 0x0303); return m[n-49:] }
	for _, tc := range []struct {
		testnum int
		head    []byte
		tail    []byte
	}{
		{0, []byte{0x00, 0x02}, append([]byte{0x00, 0x03, 0x03}, robotPMS...)},
		{1, []byte{0x41, 0x17}, append([]byte{0x00, 0x03, 0x03}, robotPMS...)},
		{2, []byte{0x00, 0x02}, append(append([]byte{0x11}, robotPMS...), 0x00, 0x11)},
		{3, []byte{0x00, 0x02}, append([]byte{0x11, 0x11, 0x11}, robotPMS...)},
		{4, []byte{0x00, 0x02}, append([]byte{0x00, 0x02, 0x02}, robotPMS...)},
	} {
		m := robotPadded(tc.testnum, n, 0x0303)
		if !bytes.Equal(m[:2], tc.head) || !bytes.HasSuffix(m, tc.tail) {
			t.Errorf("test %d: %x ... %x", tc.testnum, m[:2], tail(tc.testnum))
		}
	}
	// past the 512 bytes of rnd_padding_bytes the loop goes on with "abcd"
	// 973 bytes after "00 02": 512 of the string, 230 times "abcd", then "ab" as len reached pubkeybytes-52
	if m := robotPadded(0, 1024, 0x0303); len(m) != 1024 || m[973] != 0xcd || m[974] != 0xab || m[975] != 0 {
		t.Errorf("8192-bit key: %d bytes, %x", len(m), m[1024-52:1024-48])
	}
}

func TestRobotEncrypt(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for testnum := 0; testnum < 5; testnum++ {
		m := robotPadded(testnum, key.Size(), 0x0303)
		c, ok := robotEncrypt(&key.PublicKey, m)
		if !ok || len(c) != key.Size() {
			t.Fatalf("test %d: %v, %d bytes", testnum, ok, len(c))
		}
		back := new(big.Int).Exp(new(big.Int).SetBytes(c), key.D, key.N).FillBytes(make([]byte, key.Size()))
		if !bytes.Equal(back, m) {
			t.Errorf("test %d: decrypts to %x", testnum, back[:8])
		}
	}
	// pkeyutl refuses a message not below the modulus
	if _, ok := robotEncrypt(&key.PublicKey, bytes.Repeat([]byte{0xff}, key.Size())); ok {
		t.Errorf("encrypted a message above the modulus")
	}
}

func TestRobotResponse(t *testing.T) {
	for _, tc := range []struct {
		in, want string
	}{
		{"\x15\x03\x03\x00\x02\x02\x28", "15030300020228"},
		{"\x15\x03\x03\x00\x02\x02\x14\x15\x03\x03", "15030300020214"}, // an alert cut to its record
		{"\x15\x03\x03\x00\x02\x02\x2a", "1503030002022"},              // cut at the first letter
		{"\x15\x03\x03\x00\x02\x02\x2f", "1503030002022"},              // the same as 0x2a, then
		{"\x15\x03\x03\x00\x02\x02\x0a", "1503030002020"},
		{"", ""},
	} {
		if got := robotResponse([]byte(tc.in)); got != tc.want {
			t.Errorf("%x: %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestRobotCiphers(t *testing.T) {
	server := func(p model.Protocol, codes ...string) *model.Server {
		s := &model.Server{Protocols: map[model.Protocol]model.Offer{p: model.Offered}}
		for _, c := range codes {
			s.Ciphers = append(s.Ciphers, model.OfferedCipher{Protocol: p, Code: c})
		}
		return s
	}
	acc := func(s *model.Server) func(model.Protocol, []uint16) bool {
		return func(p model.Protocol, l []uint16) bool { return serverAccepts(s, p, l) }
	}
	if v, l := robotCiphers(server(model.TLS12, "2f"), acc(server(model.TLS12, "2f"))); v != VersionTLS12 || !slices.Equal(l, robotAESList) {
		t.Errorf("AES-CBC with TLS 1.2: %d %x", v, l)
	}
	if v, l := robotCiphers(server(model.TLS12, "0a"), acc(server(model.TLS12, "0a"))); v != VersionTLS12 || !slices.Equal(l, robotAllList) {
		t.Errorf("3DES with TLS 1.2: %d %x", v, l)
	}
	v, l := robotCiphers(server(model.TLS10, "0a"), acc(server(model.TLS10, "0a")))
	if v != VersionTLS10 || slices.Contains(l, 0x009d) || slices.Contains(l, 0xc0a1) || !slices.Contains(l, 0x000a) ||
		!slices.Contains(l, 0x0035) || !slices.Contains(l, 0x0084) {
		t.Errorf("3DES with TLS 1.0: %d %x", v, l)
	}
}

// The ROBOT lab's servers (docs/lab.md): their answers to the five tests, with and without the
// ChangeCipherSpec and Finished, and what testssl.sh concluded and how many connections it made.
func TestRobotRun(t *testing.T) {
	const (
		mac      = "15030300020214" // bad_record_mac after the Finished
		failure  = "15030300020228" // handshake_failure at once
		nothing  = robotTimedOut
		closed   = ""
		conforms = 0b10001 // tests 0 and 4 are PKCS#1 conformant
	)
	ok := func(testnum int) bool { return conforms&(1<<testnum) != 0 }
	for _, tc := range []struct {
		name   string
		answer func(testnum int, ccs bool) string
		want   string
		tests  int
	}{
		{"no oracle", func(n int, ccs bool) string {
			if ccs {
				return mac
			}
			return nothing
		}, "OK not vulnerable", 10},
		{"strong", func(n int, ccs bool) string {
			if !ok(n) {
				return failure
			}
			return mac
		}, "MEDIUM VULNERABLE, but the attack would take too long", 4},
		{"weak: the version only", func(n int, ccs bool) string {
			if n == 4 {
				return failure
			}
			return mac
		}, "MEDIUM VULNERABLE, but the attack would take too long", 5},
		{"close on bad padding", func(n int, ccs bool) string {
			if !ok(n) {
				return closed
			}
			return mac
		}, "MEDIUM VULNERABLE, but the attack would take too long", 4},
		{"silent on bad padding", func(n int, ccs bool) string {
			if !ok(n) {
				return nothing
			}
			return mac
		}, "CRITICAL VULNERABLE", 2},
	} {
		tests := 0
		v, err := robotRun(func(testnum int, ccs bool, wait time.Duration) (robotAnswer, error) {
			tests++
			return robotAnswer{response: tc.answer(testnum, ccs)}, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if got := v.Severity + " " + v.Finding; got != tc.want || tests != tc.tests {
			t.Errorf("%s: %q in %d tests, want %q in %d", tc.name, got, tests, tc.want, tc.tests)
		}
	}
}

func TestRobotConversionLine(t *testing.T) {
	b, err := os.ReadFile("../../upstream/testssl.sh")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(b), "\n")
	if l := robotConversionLine + 10; l > len(lines) || !strings.Contains(lines[l-1], `"Conversion of public key failed around line $((LINENO - 10)) "`) {
		t.Errorf("line %d of upstream/testssl.sh isn't run_robot's conversion finding", l)
	}
}

// robotAESList and robotAllList are the generated lists of the vulns package (from run_robot), as numbers.
func TestRobotListsMatchGenerated(t *testing.T) {
	b, err := os.ReadFile("../vulns/lists_gen.go")
	if err != nil {
		t.Fatal(err)
	}
	for name, list := range map[string][]uint16{"robotAESRSA": robotAESList, "robotRSA": robotAllList} {
		var want []string
		for _, c := range list {
			want = append(want, `"`+ciphers.CodeOf([]byte{byte(c >> 8), byte(c)})+`"`)
		}
		line := "var " + name + " = []string{" + strings.Join(want, ", ") + "}"
		if !strings.Contains(string(b), line+"\n") {
			t.Errorf("%s differs from lists_gen.go: %s", name, line)
		}
	}
}

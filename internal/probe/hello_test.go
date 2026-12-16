// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package probe

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/chieftools/testssl.go/internal/ossl"
)

// parsedHello is what's needed to rebuild a captured ClientHello.
type parsedHello struct {
	version  byte // highest version offered, as a Hello.Version
	ciphers  []uint16
	sni      string
	randomAt int // offsets of the fields that are random in s_client's hellos
	sidAt    int
	sidLen   int
	exts     []byte // the extensions, without their length
	extsAt   int    // offset of the extensions' length in the record
}

func parseHello(t *testing.T, rec []byte) parsedHello {
	t.Helper()
	var h parsedHello
	m := rec[9:]
	h.version = m[1]
	h.randomAt = 9 + 2
	p := 34
	h.sidAt, h.sidLen = 9+p+1, int(m[p])
	p += 1 + int(m[p])
	n := int(binary.BigEndian.Uint16(m[p:]))
	for i := 0; i < n; i += 2 {
		h.ciphers = append(h.ciphers, binary.BigEndian.Uint16(m[p+2+i:]))
	}
	p += 2 + n
	p += 1 + int(m[p])
	if p < len(m) {
		exts := m[p+2:]
		h.exts, h.extsAt = exts, 9+p
		if sn := findExtension(exts, 0x0000); sn != nil {
			h.sni = string(sn[5:])
		}
		if sv := findExtension(exts, 0x002b); sv != nil && bytes.Contains(sv[1:], []byte{0x03, 0x04}) {
			h.version = VersionTLS13
		}
	}
	return h
}

func TestHellosMatchTestssl(t *testing.T) {
	f, err := os.Open("testdata/hellos.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) != 3 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		kind, name := fields[0], fields[1]
		want, err := hex.DecodeString(fields[2])
		if err != nil {
			t.Fatal(err)
		}
		h := parseHello(t, want)
		var got []byte
		switch kind {
		case "socket":
			got = socketHello(h, name, ossl.OpenSSL35)
		case "openssl":
			suites := h.ciphers
			if suites[len(suites)-1] == SCSVRenegotiation {
				suites = suites[:len(suites)-1]
			}
			hello := OpenSSLHello{Build: ossl.OpenSSL35, Version: h.version, Ciphers: suites, SNI: h.sni}
			if strings.Contains(name, "-sigalgs") {
				sa := findExtension(h.exts, 0x000d)
				for i := 2; i+1 < len(sa); i += 2 {
					hello.SigAlgs = append(hello.SigAlgs, binary.BigEndian.Uint16(sa[i:]))
				}
			}
			hello.Status = strings.Contains(name, "-status")
			hello.NoTicket = strings.Contains(name, "-no_ticket")
			if strings.HasPrefix(name, "range") {
				hello.Range, hello.Min = true, VersionTLS10
				hello.DefaultSecLevel = strings.HasSuffix(name, "-default")
				if strings.HasPrefix(name, "range12") {
					hello.Version = VersionTLS12
				}
				for len(suites) > 0 && suites[0]>>8 == 0x13 {
					hello.TLS13 = append(hello.TLS13, suites[0])
					suites = suites[1:]
				}
				hello.Ciphers = suites
				// an explicit -curves list gets one key share, OpenSSL's default groups two
				shares := 0
				if ks := findExtension(h.exts, 0x0033); ks != nil {
					for i := 2; i+4 <= len(ks); i += 4 + int(binary.BigEndian.Uint16(ks[i+2:])) {
						shares++
					}
				}
				if g := findExtension(h.exts, 0x000a); g != nil && shares < 2 {
					for i := 2; i+1 < len(g); i += 2 {
						hello.Groups = append(hello.Groups, binary.BigEndian.Uint16(g[i:]))
					}
				}
			}
			got = hello.Record()
			if len(got) == len(want) {
				// s_client's random, session ID and key shares are random
				mask := func(b []byte) {
					copy(b[h.randomAt:], make([]byte, 32))
					copy(b[h.sidAt:], make([]byte, h.sidLen))
					if ks := findExtension(b[h.extsAt+2:], 0x0033); ks != nil {
						for i := 2; i+4 <= len(ks); {
							n := int(binary.BigEndian.Uint16(ks[i+2:]))
							clear(ks[i+4 : i+4+n])
							i += 4 + n
						}
					}
				}
				got, want = append([]byte{}, got...), append([]byte{}, want...)
				mask(got)
				mask(want)
			}
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s %s: hello differs\n got  %x\n want %x", kind, name, got, want)
		}
	}
}

// socketHello rebuilds testssl.sh's own hello from its label: the mode and the extensions added, "all++0012+0005"
// for mode "all+". Its random and key shares are fixed, so the bytes are identical.
func socketHello(h parsedHello, name string, b *ossl.Build) []byte {
	mode, types := name, []uint16(nil)
	for {
		i := strings.LastIndex(mode, "+")
		if i <= 0 || len(mode)-i-1 != 4 {
			break
		}
		var typ uint16
		fmt.Sscanf(mode[i+1:], "%04x", &typ)
		types, mode = append([]uint16{typ}, types...), mode[:i]
	}
	hello := Hello{Version: h.version, Ciphers: h.ciphers, Mode: mode, SNI: h.sni, Build: b}
	if name == "ephemeralkey" || len(types) == 0 && mode != "all" && mode != "all+" {
		hello.Mode = "ephemeralkey"
	}
	for _, typ := range types {
		hello.Extra = append(hello.Extra, extension(typ, findExtension(h.exts, typ))...)
	}
	return hello.Record()
}

// TestSockets102MatchTestssl rebuilds testssl.sh's TLS 1.3 hellos whose reply it decrypts as it sends them with
// OpenSSL 1.0.2-bad: only the groups that build can derive a key with.
func TestSockets102MatchTestssl(t *testing.T) {
	f, err := os.Open("testdata/sockets-1.0.2-bad.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	n := 0
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) != 3 || fields[0] != "socket" {
			continue
		}
		want, err := hex.DecodeString(fields[2])
		if err != nil {
			t.Fatal(err)
		}
		if got := socketHello(parseHello(t, want), fields[1], ossl.Bad102); !bytes.Equal(got, want) {
			t.Errorf("%s: hello differs\n got  %x\n want %x", fields[1], got, want)
		}
		n++
	}
	if n < 20 {
		t.Fatalf("only %d hellos", n)
	}
}

// TestHellos102MatchTestssl rebuilds the hellos s_client of OpenSSL 1.0.2-bad sent for testssl.sh, from the
// options of each command: the protocol, the -cipher list as testssl.sh gave it (OpenSSLHello leaves out what
// s_client doesn't offer), -curves, -no_ticket, -fallback_scsv, -no_comp and a resumed session.
func TestHellos102MatchTestssl(t *testing.T) {
	f, err := os.Open("testdata/hellos-1.0.2-bad.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	n := 0
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) != 3 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		want, err := hex.DecodeString(fields[2])
		if err != nil {
			t.Fatal(err)
		}
		h := parseHello(t, want)
		hello := OpenSSLHello{Build: ossl.Bad102, Version: VersionTLS12, SNI: h.sni,
			Compress: !strings.Contains(fields[1], "-no_comp")}
		for _, o := range strings.Split(fields[1], ",") {
			name, val, _ := strings.Cut(o, "=")
			switch name {
			case "-ssl3":
				hello.Version = VersionSSL3
			case "-tls1":
				hello.Version = VersionTLS10
			case "-tls1_1", "-no_tls1_2":
				hello.Version = VersionTLS11
			case "-cipher":
				hello.Ciphers = []uint16{}
				for _, c := range strings.Split(val, ":") {
					var code uint16
					fmt.Sscanf(c, "%04x", &code)
					hello.Ciphers = append(hello.Ciphers, code)
				}
			case "-curves":
				g := findExtension(h.exts, 0x000a)
				for i := 2; i+1 < len(g); i += 2 {
					hello.Groups = append(hello.Groups, binary.BigEndian.Uint16(g[i:]))
				}
			case "-no_ticket":
				hello.NoTicket = true
			case "-fallback_scsv":
				hello.FallbackSCSV = true
			case "-sess_in":
				hello.SessionID = want[h.sidAt : h.sidAt+h.sidLen]
				hello.TicketData = findExtension(h.exts, 0x0023)
			}
		}
		got := hello.Record()
		if len(got) == len(want) {
			got, want = append([]byte{}, got...), append([]byte{}, want...)
			copy(got[h.randomAt:], make([]byte, 32))
			copy(want[h.randomAt:], make([]byte, 32))
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%.80s: hello differs\n got  %x\n want %x", fields[1], got, want)
		}
		n++
	}
	if n < 200 {
		t.Fatalf("only %d hellos", n)
	}
}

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
			// testssl.sh's own hellos have a fixed random and fixed key shares: identical bytes
			// the name is the mode and the extensions added, "all++0012+0005" for mode "all+"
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
			hello := Hello{Version: h.version, Ciphers: h.ciphers, Mode: mode, SNI: h.sni}
			if name == "ephemeralkey" || len(types) == 0 && mode != "all" {
				hello.Mode = "ephemeralkey"
			}
			for _, typ := range types {
				hello.Extra = append(hello.Extra, extension(typ, findExtension(h.exts, typ))...)
			}
			got = hello.Record()
		case "openssl":
			suites := h.ciphers
			if suites[len(suites)-1] == SCSVRenegotiation {
				suites = suites[:len(suites)-1]
			}
			hello := OpenSSLHello{Version: h.version, Ciphers: suites, SNI: h.sni}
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

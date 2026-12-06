package probe

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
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
			got = Hello{Version: h.version, Ciphers: h.ciphers, Mode: "ephemeralkey", SNI: h.sni}.Record()
		case "openssl":
			suites := h.ciphers
			if h.version == VersionTLS10 && suites[len(suites)-1] == SCSVRenegotiation {
				suites = suites[:len(suites)-1]
			}
			got = OpenSSLHello{Version: h.version, Ciphers: suites, SNI: h.sni}.Record()
			if len(got) == len(want) {
				// s_client's random, session ID and key shares are random
				mask := func(b []byte) {
					copy(b[h.randomAt:], make([]byte, 32))
					copy(b[h.sidAt:], make([]byte, h.sidLen))
					if i := bytes.Index(b, []byte{0x11, 0xec, 0x04, 0xc0}); i >= 0 {
						copy(b[i+4:], make([]byte, 1216+4+32))
						copy(b[i+4+1216:], []byte{0x00, 0x1d, 0x00, 0x20})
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

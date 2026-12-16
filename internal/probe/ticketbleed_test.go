// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package probe

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/chieftools/testssl.go/internal/ossl"
)

// labTicket is the ticket of the lab's ticketsrv: n bytes, the last replaced by tail.
func labTicket(n int, tail []byte) []byte {
	t := make([]byte, n)
	for i := range t {
		t[i] = byte(0x41 + i*7%50)
	}
	copy(t[n-len(tail):], tail)
	return t
}

// The hellos testssl.sh sent to the ticket lab (docs/lab.md), byte for byte.
func TestTicketbleedHelloMatchesTestssl(t *testing.T) {
	f, err := os.Open("testdata/ticketbleed-hellos.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	cases := 0
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "#") {
			continue
		}
		var build, tailHex, helloHex string
		var n int
		if _, err := fmt.Sscan(line, &build, &n, &tailHex, &helloHex); err != nil {
			t.Fatal(err)
		}
		var tail []byte
		if tailHex != "-" {
			tail, _ = hex.DecodeString(tailHex)
		}
		want, _ := hex.DecodeString(helloHex)
		got, sent := ticketbleedHello(0x03, ticketDump(labTicket(n, tail), build == ossl.Bad102.Name))
		// the server logged the record as its header gives the length: a ticket of 256 bytes or more
		// makes the hello a byte longer (dec02hex's third digit)
		if rec := 5 + int(got[3])<<8 + int(got[4]); n >= 256 && len(got) == rec+1 {
			got = got[:rec]
		}
		if !sent || !bytes.Equal(got, want) {
			t.Errorf("%s, %d-byte ticket: sent %v\n got %x\nwant %x", build, n, sent, got, want)
		}
		cases++
	}
	if cases != 5 {
		t.Fatalf("%d cases", cases)
	}
}

// testssl.sh's printf stops at the escapes that s_client's dump leaves broken; it sent no whole hello in
// the lab for these.
func TestTicketbleedHelloBroken(t *testing.T) {
	for _, tc := range []struct {
		name     string
		ticket   []byte
		truncate bool
	}{
		{"a '-' after the last byte (200 bytes)", labTicket(200, nil), true},
		{"a '-' after the last byte, 3.5.9", labTicket(200, nil), false},
		{"1.0.2's <SPACES/NULS>", labTicket(160, []byte{0x41, 0x00}), true},
		{"1.0.2's <SPACES/NULS>, a space", labTicket(161, []byte{0x20}), true},
	} {
		if _, sent := ticketbleedHello(0x03, ticketDump(tc.ticket, tc.truncate)); sent {
			t.Errorf("%s: sent", tc.name)
		}
	}
	if _, sent := ticketbleedHello(0x03, ticketDump(labTicket(160, []byte{0x00}), false)); !sent {
		t.Errorf("3.5.9 doesn't truncate its dump")
	}
}

func TestPrintfEscapes(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string // hex
		ok   bool
	}{
		{`\x16\x03\x01`, "160301", true},
		{`\x12c`, "1263", true}, // dec02hex of 300
		{`\x5\x00`, "0500", true},
		{`\x50\x<SPACES/NULS>\x00`, "50", false},
		{`\x4f\x\x00`, "4f", false},
	} {
		got, ok := printfEscapes(tc.in)
		if hex.EncodeToString(got) != tc.want || ok != tc.ok {
			t.Errorf("%s: %x %v, want %s %v", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestTicketbleedVerdict(t *testing.T) {
	serverHello := func(sid []byte) []byte {
		b := append([]byte{0x16, 0x03, 0x03, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x03, 0x03}, make([]byte, 32)...)
		b = append(b, byte(len(sid)))
		b = append(b, sid...)
		return append(b, 0xc0, 0x2f, 0x00, 0x00, 0x0f, 0x00, 0x23, 0x00, 0x00, 0xff, 0x01, 0x00, 0x01, 0x00, 0x00, 0x0b)
	}
	f5 := func(pad byte) []byte {
		return serverHello(append(append([]byte{}, ticketbleedSID...), bytes.Repeat([]byte{pad}, 26)...))
	}
	echo := serverHello(ticketbleedSID)
	for _, tc := range []struct {
		name    string
		replies [][]byte
		want    string
	}{
		{"alert", [][]byte{{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x32}}, "OK not vulnerable"},
		{"nothing", [][]byte{nil}, "OK not vulnerable"},
		{"F5", [][]byte{f5(1), f5(2), f5(3)}, "CRITICAL VULNERABLE"},
		{"the same memory twice", [][]byte{f5(1), f5(1), f5(3)}, "OK not vulnerable, returned potential memory fragments do not differ"},
		{"session ID echoed", [][]byte{echo, echo, echo}, "OK not vulnerable, returned potential memory fragments do not differ"},
		{"crypto/tls: no session ID", [][]byte{serverHello(nil), serverHello(nil), serverHello(nil)},
			"DEBUG test failed, non reproducible results. 0 TLS Session IDs 0, C02F00000F00230000FF01000100000B,C02F00000F00230000FF01000100000B,C02F00000F00230000FF01000100000B"},
		{"no TLS", [][]byte{[]byte("HTTP/1.1 400 Bad Request\r\n")},
			"DEBUG test failed, around " + strconv.Itoa(ticketbleedLine) + " (debug info: 48, 5454502F31)"},
	} {
		v := ticketbleedVerdict(tc.replies)
		if got := v.Severity + " " + v.Finding; got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// The "test failed" finding gives testssl.sh's $LINENO: it moves with upstream/testssl.sh.
func TestTicketbleedLine(t *testing.T) {
	b, err := os.ReadFile("../../upstream/testssl.sh")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(b), "\n")
	if ticketbleedLine > len(lines) || !strings.Contains(lines[ticketbleedLine-1], `fileout "$jsonID" "DEBUG" "test failed, around $LINENO`) {
		t.Errorf("line %d of upstream/testssl.sh isn't run_ticketbleed's test failed finding", ticketbleedLine)
	}
}

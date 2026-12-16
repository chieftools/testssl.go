// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package probe

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/chieftools/testssl.go/internal/model"
)

// run_ticketbleed gets a session ticket with s_client, then sends up to three fixed ClientHellos with it
// and a 6-byte session ID. An F5 that echoes a 32-byte session ID padded with memory is vulnerable.
// The ticket reaches the hello through s_client's hex dump and a sed pipeline, and the hello through
// printf; ticketbleedHello follows that text, and the quirks it brings.

// ticketbleedWait is CCS_MAX_WAITSOCK, sockread's wait for each reply.
const ticketbleedWait = 5 * time.Second

// ticketbleedLine is the $LINENO run_ticketbleed's "test failed" finding gives, in upstream/testssl.sh.
const ticketbleedLine = 18379

// ticketbleedSID is the session ID the hello offers, and what testssl.sh looks for in the reply.
var ticketbleedSID = []byte{0x00, 0x0b, 0xad, 0xc0, 0xde, 0x00}

// optionsHello12 is s_client through s_client_options with -tls1_2 (rangeHello: without a protocol option,
// and -no_tls1_3 with an OpenSSL that has TLS 1.3): 3.5.9's -cipher of all suites, 1.0.2's defaults (down
// to SSLv3 for a range). Like hello12 it offers the suites and curves whose handshake the probe completes.
func (sc *Scan) optionsHello12(rangeHello bool) OpenSSLHello {
	h := sc.hello12(handshake12Opts{rangeHello: rangeHello})
	if !sc.ossl().TLS13 {
		if rangeHello {
			h.Min = VersionSSL3
		}
		return h
	}
	h.Ciphers = nil
	for _, c := range osslAll {
		if _, ok := suites12[c]; ok {
			h.Ciphers = append(h.Ciphers, c)
		}
	}
	return h
}

func (sc *Scan) ticketbleed(ctx context.Context, s *model.Server) (model.Verdict, error) {
	// tls_proto and tls_hexcode: the highest protocol below TLS 1.3 the server offers
	var version byte
	switch {
	case s.Offers(model.TLS12):
		version = VersionTLS12
	case s.Offers(model.TLS11):
		version = VersionTLS11
	case s.Offers(model.TLS10):
		version = VersionTLS10
	default:
		return model.Verdict{}, ErrProbeUnsupported // SSLv3: no handshake completion
	}
	h := sc.optionsHello12(false)
	h.Version = version
	out := &hs12{}
	r, err := sc.send(ctx, handshake12Hello{OpenSSLHello: h, out: out})
	if err != nil {
		return model.Verdict{}, err
	}
	if !r.OK() {
		host, port, _ := net.SplitHostPort(sc.Target.Addr)
		return model.Verdict{Severity: "WARN", Finding: fmt.Sprintf("%s unable to connect to %s:%s when testing for ticketbleed.",
			sc.ossl().Path, host, port)}, nil
	}
	if !out.completed || len(out.ticket) == 0 {
		return model.Verdict{Severity: "OK", Finding: "not vulnerable"}, nil // no session tickets
	}
	hello, sent := ticketbleedHello(version, ticketDump(out.ticket, !sc.ossl().TLS13))
	if !sent {
		// printf stopped at a broken escape: the server waits for the rest of the record, and sockread
		// gets nothing ("reply empty")
		return model.Verdict{Severity: "OK", Finding: "not vulnerable"}, nil
	}
	var replies [][]byte
	for i := 0; i < 3; i++ {
		reply, err := sc.ticketbleedReply(ctx, hello)
		if err != nil {
			return model.Verdict{}, err
		}
		replies = append(replies, reply)
		if len(reply) == 0 || reply[0] != 0x16 {
			break
		}
	}
	return ticketbleedVerdict(replies), nil
}

// ticketbleedReply sends the hello and returns what one sockread gets.
func (sc *Scan) ticketbleedReply(ctx context.Context, hello []byte) ([]byte, error) {
	c, err := sc.dialTarget(ctx)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if _, err := c.Write(hello); err != nil {
		return nil, nil
	}
	reply, _ := readChunk(c, 32768, ticketbleedWait)
	c.Write([]byte{0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x00}) // send_close_notify
	return reply, nil
}

// ticketbleedVerdict reads the replies as run_ticketbleed does: an alert or nothing ends it, a
// ServerHello's 16 bytes from the session ID on are kept.
func ticketbleedVerdict(replies [][]byte) model.Verdict {
	hexOf := func(b []byte, from, n int) string {
		if from >= len(b) {
			return ""
		}
		return strings.ToUpper(hex.EncodeToString(b[from:min(from+n, len(b))]))
	}
	var sids, memory []string
	for _, r := range replies {
		switch {
		case len(r) > 0 && r[0] == 0x15, len(r) == 0:
			// testssl.sh breaks out with "not vulnerable"; after a ServerHello it would also judge the
			// ones it has, a second finding this can't hold
			return model.Verdict{Severity: "OK", Finding: "not vulnerable"}
		case r[0] == 0x16:
			sids = append(sids, hexOf(r, 44, 16))
			memory = append(memory, hexOf(r, 44+len(ticketbleedSID), 16-len(ticketbleedSID)))
		default:
			return model.Verdict{Severity: "DEBUG", Finding: fmt.Sprintf("test failed, around %d (debug info: %s, %s)",
				ticketbleedLine, hexOf(r, 0, 1), hexOf(r, 1, 5))}
		}
	}
	want := strings.ToUpper(hex.EncodeToString(ticketbleedSID))
	found := 0
	for _, sid := range sids {
		if strings.Contains(sid, want) {
			found++
		}
	}
	if found == 3 {
		if memory[0] != memory[1] && memory[1] != memory[2] {
			return model.Verdict{Severity: "CRITICAL", Finding: "VULNERABLE"}
		}
		return model.Verdict{Severity: "OK", Finding: "not vulnerable, returned potential memory fragments do not differ"}
	}
	for len(sids) < 3 {
		sids = append(sids, "")
	}
	return model.Verdict{Severity: "DEBUG", Finding: fmt.Sprintf("test failed, non reproducible results. %d TLS Session IDs %d, %s,%s,%s",
		found, found, sids[0], sids[1], sids[2])}
}

// ticketDump is the ticket as testssl.sh takes it from s_client's "TLS session ticket:" dump
// (BIO_dump_indent with an indent of 4), through
//
//	sed -e 's/^.* - /x/g' -e 's/  .*$//g' | tr '\n' ',' | sed -e 's/ /,x/g' -e 's/-/,x/g'
//
// 1.0.2 (truncate) leaves the trailing spaces and NULs out of the dump and ends it with a
// "<SPACES/NULS>" line; both put a '-' after the eighth byte of a line, also when it is the last.
func ticketDump(ticket []byte, truncate bool) string {
	n, trailing := len(ticket), 0
	if truncate {
		for n > 0 && (ticket[n-1] == ' ' || ticket[n-1] == 0) {
			n--
			trailing++
		}
	}
	var lines []string
	for off := 0; off < n; off += 16 {
		var b strings.Builder
		fmt.Fprintf(&b, "    %04x - ", off)
		for j := 0; j < 16; j++ {
			if off+j >= n {
				b.WriteString("   ")
				continue
			}
			sep := ' '
			if j == 7 {
				sep = '-'
			}
			fmt.Fprintf(&b, "%02x%c", ticket[off+j], sep)
		}
		b.WriteString("  ")
		for j := 0; j < 16 && off+j < n; j++ {
			if ch := ticket[off+j]; ch >= ' ' && ch <= '~' {
				b.WriteByte(ch)
			} else {
				b.WriteByte('.')
			}
		}
		lines = append(lines, b.String())
	}
	if trailing > 0 {
		lines = append(lines, fmt.Sprintf("    %04x - <SPACES/NULS>", n+trailing))
	}
	var joined strings.Builder
	for _, l := range lines {
		if i := strings.LastIndex(l, " - "); i >= 0 { // greedy ^.*
			l = "x" + l[i+3:]
		}
		if i := strings.Index(l, "  "); i >= 0 {
			l = l[:i]
		}
		joined.WriteString(l)
		joined.WriteByte(',')
	}
	return strings.NewReplacer(" ", ",x", "-", ",x").Replace(joined.String())
}

// ticketbleedHello is run_ticketbleed's ClientHello for the protocol's minor version, with the ticket as
// ticketDump gives it: its length in bytes is the text's length / 4, written by dec02hex (three hex
// digits from 256 on); the extensions length stays 0x015b, right only for a ticket of 194 bytes. sent is
// false when coreutils' printf, which choose_printf picks in the image, stops at an escape without hex
// digits; it writes nothing more, and the record stays incomplete.
func ticketbleedHello(minor byte, ticket string) (hello []byte, sent bool) {
	lt := len(ticket) / 4
	lch := len(ticketbleedSID) + 300 + lt
	hex2 := func(n int) string { return fmt.Sprintf("x%02x", n) }
	hex4 := func(n int) string { a := fmt.Sprintf("%04x", n); return "x" + a[:2] + ",x" + a[2:] }
	var b strings.Builder
	b.WriteString(",x16,x03,x01," + hex4(lch+4) + ",x01,x00," + hex4(lch) + ",x03," + hex2(int(minor)) + ",")
	b.WriteString("xee,xee,x5b,x90,x9d,x9b,x72,x0b,xbc,x0c,xbc,x2b,x92,xa8,x48,x97," +
		"xcf,xbd,x39,x04,xcc,x16,x0b,x85,x03,x90,x9f,x77,x04,x33,xff,xff,")
	b.WriteString(hex2(len(ticketbleedSID)) + ",")
	for _, c := range ticketbleedSID {
		b.WriteString(hex2(int(c)) + ",")
	}
	b.WriteString("x00,x6a," +
		"xc0,x14,xc0,x13,xc0,x0a,xc0,x21,x00,x39,x00,x38,x00,x88,x00,x87,xc0,x0f,xc0,x05,x00,x35,x00,x84," +
		"xc0,x12,xc0,x08,xc0,x1c,xc0,x1b,x00,x16,x00,x13,xc0,x0d,xc0,x03,x00,x0a,xc0,x13,xc0,x09,xc0,x1f," +
		"xc0,x1e,x00,x33,x00,x32,x00,x9a,x00,x99,x00,x45,x00,x44,xc0,x0e,xc0,x04,x00,x2f,x00,x96,x00,x41," +
		"xc0,x11,xc0,x07,xc0,x0c,xc0,x02,x00,x05,x00,x04,x00,x15,x00,x12,xc0,x30,xc0,x2f,x00,x9d,x00,x9c," +
		"x00,x3d,x00,x3c,x00,x9f,x00,x9e,x00,xff,x01,x00,x01,x5b,")
	b.WriteString("x00,x15,x00,x38," + strings.Repeat("x00,", 56))
	b.WriteString("x00,x0b,x00,x04,x03,x00,x01,x02,")
	b.WriteString("x00,x0a,x00,x34,x00,x32," +
		"x00,x0e,x00,x0d,x00,x19,x00,x0b,x00,x0c,x00,x18,x00,x09,x00,x0a,x00,x16,x00,x17,x00,x08,x00,x06,x00,x07," +
		"x00,x14,x00,x15,x00,x04,x00,x05,x00,x12,x00,x13,x00,x01,x00,x02,x00,x03,x00,x0f,x00,x10,x00,x11,")
	b.WriteString("x00,x0d,x00,x10,x00,x0e,x04,x01,x05,x01,x02,x01,x04,x03,x05,x03,x02,x03,x02,x02,")
	b.WriteString("x00,x23,x00," + hex2(lt) + ",")
	b.WriteString(ticket)
	b.WriteString("x00,x0f,x00,x01,x01")
	return printfEscapes(strings.ReplaceAll(b.String(), ",", `\`))
}

// printfEscapes is coreutils printf on testssl.sh's hex strings: \xH or \xHH is a byte, other characters
// stand for themselves; at \x without a hex digit it stops (ok false).
func printfEscapes(s string) (out []byte, ok bool) {
	isHex := func(c byte) bool { return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' }
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) || s[i+1] != 'x' {
			out = append(out, s[i])
			continue
		}
		j := i + 2
		for j < len(s) && j < i+4 && isHex(s[j]) {
			j++
		}
		if j == i+2 {
			return out, false
		}
		v, _ := strconv.ParseUint(s[i+2:j], 16, 8)
		out = append(out, byte(v))
		i = j - 1
	}
	return out, true
}

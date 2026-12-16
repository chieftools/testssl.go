// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package probe

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"

	"github.com/chieftools/testssl.go/internal/model"
	"github.com/chieftools/testssl.go/internal/ossl"
)

// run_renego makes two s_client connections with the same hello (-legacy_renegotiation, which 1.0.2 gets
// for the second, doesn't change it): one for the renegotiation_info of the ServerHello, one that
// renegotiates. renego makes one connection for both: its ServerHello gives secure_renego, and its
// renegotiations, as s_client makes them on the "R" lines testssl.sh feeds it, secure_client_renego.

const (
	// renegoAttempts is SSL_RENEG_ATTEMPTS, for a server that testssl.sh found to speak HTTP; any other
	// gets one. testssl.sh sends one "R" more than that.
	renegoAttempts = 10
	// renegoWait is SSL_RENEG_WAIT, the sleep before each "R".
	renegoWait = 250 * time.Millisecond
)

// The outcomes of s_client's renegotiations, as run_renego's tmp_result before its loop_reneg rules.
const (
	renegoCompleted = 0 // every "R" renegotiated, s_client ended at the end of its input
	renegoFailed    = 1 // the server refused or closed (an alert, close_notify, a TCP close or reset)
	renegoTimedOut  = 2 // the watchdog killed s_client after attempts*3+3 seconds
)

// renegoResult is what run_renego reads of its renegotiating s_client.
type renegoResult struct {
	completed bool // the first handshake
	started   int  // the RENEGOTIATING lines: renegotiations begun
	outcome   int
}

// renegoHello is s_client's hello of run_renego. The dialer completes its TLS 1.2 handshake and, with
// attempts > 0, renegotiates attempts+1 times on it.
type renegoHello struct {
	OpenSSLHello
	attempts int
	out      *renegoResult
	wait     time.Duration
}

func (h renegoHello) withBuild(b *ossl.Build) ClientHello {
	h.OpenSSLHello = h.OpenSSLHello.withBuild(b).(OpenSSLHello)
	return h
}

// renegoHello is `s_client $(s_client_options "$proto ...")` of run_renego: no protocol option, and
// -no_tls1_3 with an OpenSSL that has TLS 1.3.
func (sc *Scan) renegoHello() OpenSSLHello { return sc.optionsHello12(true) }

// renego runs run_renego's connections as one. withClient: secure_client_renego is wanted too (it isn't
// when the server requires a client certificate).
func (sc *Scan) renego(ctx context.Context, s *model.Server, withClient bool) (secure, client model.Verdict, err error) {
	h := renegoHello{OpenSSLHello: sc.renegoHello(), out: &renegoResult{}, wait: renegoWait}
	if withClient {
		h.attempts = 1
		if s.Service == "HTTP" {
			h.attempts = renegoAttempts
		}
	}
	r, err := sc.send(ctx, h)
	if err != nil {
		return secure, client, err
	}
	secure = secureRenegoVerdict(r)
	if withClient {
		client = clientRenegoVerdict(s.Service == "HTTP", *h.out)
	}
	return secure, client, nil
}

// secureRenegoVerdict reads the first s_client of run_renego: a ServerHello is a connection
// (sclient_connect_successful: s_client prints the suite even when the handshake fails later), and
// without a renegotiation_info extension OpenSSL prints "Secure Renegotiation IS NOT supported".
func secureRenegoVerdict(r *Reply) model.Verdict {
	if !r.OK() {
		return model.Verdict{Severity: "WARN", Finding: "OpenSSL handshake didn't succeed"}
	}
	if _, ok := r.Extension(0xff01); ok {
		return model.Verdict{Severity: "OK", Finding: "supported"}
	}
	return model.Verdict{Severity: "CRITICAL", Finding: "VULNERABLE"}
}

// clientRenegoVerdict is run_renego's reading of the second s_client: its exit code or "closed"
// (tmp_result), the watchdog, and the number of RENEGOTIATING lines (loop_reneg).
func clientRenegoVerdict(http bool, res renegoResult) model.Verdict {
	result, loops := res.outcome, res.started
	if result == renegoFailed && loops == 1 {
		result = 3
	}
	if !http {
		if loops == 2 {
			result = renegoCompleted // "theoretic possible case": the second "R" counts as a renegotiation
		}
		switch result {
		case renegoCompleted:
			return model.Verdict{Severity: "MEDIUM", Finding: "VULNERABLE, potential DoS threat"}
		case renegoTimedOut:
			return model.Verdict{Severity: "OK", Finding: "likely not vulnerable (timed out)"}
		default:
			return model.Verdict{Severity: "OK", Finding: "not vulnerable"}
		}
	}
	switch result {
	case renegoCompleted:
		return model.Verdict{Severity: "HIGH", Finding: "VULNERABLE, DoS threat"}
	case 3:
		return model.Verdict{Severity: "OK", Finding: "not vulnerable"}
	default: // a disconnect after more than one renegotiation, or the watchdog
		return model.Verdict{Severity: "OK", Finding: "not vulnerable, mitigated"}
	}
}

// complete12 finishes the first handshake, then renegotiates as s_client does on each "R": a new
// handshake inside the protected connection, refused by most servers.
func (h renegoHello) complete12(c net.Conn, r *Reply, ch []byte) {
	out := h.out
	out.outcome = renegoFailed // s_client's exit code when the first handshake fails
	if h.attempts == 0 {
		return // the ServerHello is all the first s_client gives
	}
	deadline := r.started.Add(time.Duration(h.attempts*3+3) * time.Second)
	c.SetDeadline(deadline)
	f, ok := answer12(r, ch)
	if !ok {
		return
	}
	msg := append(f.plain(), f.w.seal(0x16, f.fin)...)
	if _, err := c.Write(msg); err != nil {
		return
	}
	first := &hs12{}
	readFinish12(c, first, nil)
	f.rd.pastFinished(first.finished)
	if !first.completed {
		return
	}
	out.completed = true
	timedOut := func() bool { return !time.Now().Before(deadline) }
	for i := 0; i <= h.attempts; i++ {
		if time.Now().Add(h.wait).After(deadline) {
			out.outcome = renegoTimedOut
			return
		}
		if closedWhileWaiting(c, h.wait, deadline) {
			return // s_client printed "closed" and ended before it read the "R"
		}
		out.started++
		next, ok := h.renegotiate(c, f, ch)
		if !ok {
			if timedOut() {
				out.outcome = renegoTimedOut
			}
			return
		}
		f = next
	}
	out.outcome = renegoCompleted
	c.Write(f.w.seal(0x15, []byte{1, 0})) // s_client's shutdown at the end of its input
}

// closedWhileWaiting waits as testssl.sh does before each "R" and reports whether the server ended the
// connection meanwhile: an alert (close_notify included), EOF or a reset. Application data, which s_client
// would print, doesn't end it.
func closedWhileWaiting(c net.Conn, wait time.Duration, deadline time.Time) bool {
	until := time.Now().Add(wait)
	defer c.SetReadDeadline(deadline)
	hdr := make([]byte, 5)
	for {
		c.SetReadDeadline(until)
		if _, err := io.ReadFull(c, hdr); err != nil {
			var ne net.Error
			return !(errors.As(err, &ne) && ne.Timeout())
		}
		if hdr[0] == 0x15 {
			return true
		}
		c.SetReadDeadline(deadline)
		if _, err := io.CopyN(io.Discard, c, int64(binary.BigEndian.Uint16(hdr[3:]))); err != nil {
			return true
		}
	}
}

// renegotiate makes one renegotiation on the connection that f protects; ok is false when the server
// doesn't complete it.
func (h renegoHello) renegotiate(c net.Conn, f *flight12, ch []byte) (*flight12, bool) {
	nch, err := renegotiationHello(ch, f.vd)
	if err != nil {
		return nil, false
	}
	if _, err := c.Write(f.w.seal(0x16, nch)); err != nil {
		return nil, false
	}
	r := &Reply{Alert: -1}
	if !readRenegotiation(c, r, f.rd) {
		return nil, false
	}
	next, ok := answer12(r, nch)
	if !ok {
		return nil, false
	}
	msg := f.w.seal(0x16, next.flight)
	msg = append(msg, f.w.seal(0x14, []byte{1})...)
	msg = append(msg, next.w.seal(0x16, next.fin)...)
	if _, err := c.Write(msg); err != nil {
		return nil, false
	}
	done := &hs12{}
	readFinish12(c, done, f.rd.open)
	next.rd.pastFinished(done.finished)
	return next, done.completed
}

// readRenegotiation reads the server's flight of a renegotiation, protected by rd, up to its
// ServerHelloDone. An alert, application data or the end of the connection end it: s_client fails.
func readRenegotiation(c net.Conn, r *Reply, rd *writer12) bool {
	var hs []byte
	hdr := make([]byte, 5)
	for {
		if _, err := io.ReadFull(c, hdr); err != nil {
			return false
		}
		n := int(binary.BigEndian.Uint16(hdr[3:]))
		if n > 1<<14+2048 {
			return false
		}
		body := make([]byte, n)
		if _, err := io.ReadFull(c, body); err != nil {
			return false
		}
		typ, pt, err := rd.open(hdr, body)
		if err != nil || typ != 0x16 {
			return false
		}
		hs = append(hs, pt...)
		for len(hs) >= 4 {
			mlen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
			if len(hs) < 4+mlen {
				break
			}
			typ, msg := hs[0], hs[4:4+mlen]
			if typ != 0 { // a HelloRequest isn't part of the handshake
				r.raw = append(r.raw, append([]byte{}, hs[:4+mlen]...))
				done, err := r.handshake(typ, msg)
				if err != nil {
					return false
				}
				if done {
					return r.HelloDone
				}
			}
			hs = hs[4+mlen:]
		}
	}
}

// renegotiationHello is OpenSSL's ClientHello of a renegotiation, made from the ClientHello message of
// the first handshake: a new random, no session ID, no TLS_EMPTY_RENEGOTIATION_INFO_SCSV, an empty
// session ticket extension and a renegotiation_info extension with the client's verify_data of the
// previous handshake (RFC 5746 3.5), which OpenSSL sends in every renegotiation.
func renegotiationHello(ch, vd []byte) ([]byte, error) {
	if len(ch) < 4+2+32+1 {
		return nil, errMalformed
	}
	b := ch[4:]
	out := append([]byte{}, b[:2]...)
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		return nil, err
	}
	out = append(out, random...)
	out = append(out, 0) // no session ID
	p := 34
	p += 1 + int(b[p])
	if len(b) < p+2 {
		return nil, errMalformed
	}
	n := int(binary.BigEndian.Uint16(b[p:]))
	if len(b) < p+2+n+1 {
		return nil, errMalformed
	}
	var suites []byte
	for i := p + 2; i+1 < p+2+n; i += 2 {
		if b[i] == 0x00 && b[i+1] == 0xff {
			continue
		}
		suites = append(suites, b[i], b[i+1])
	}
	out = binary.BigEndian.AppendUint16(out, uint16(len(suites)))
	out = append(out, suites...)
	p += 2 + n
	cm := int(b[p])
	if len(b) < p+1+cm {
		return nil, errMalformed
	}
	out = append(out, b[p:p+1+cm]...)
	p += 1 + cm
	ri := append([]byte{byte(len(vd))}, vd...)
	var exts []byte
	add := func(typ uint16, data []byte) {
		exts = binary.BigEndian.AppendUint16(exts, typ)
		exts = binary.BigEndian.AppendUint16(exts, uint16(len(data)))
		exts = append(exts, data...)
	}
	sawRI := false
	if len(b) >= p+2 {
		e := b[p+2:]
		if int(binary.BigEndian.Uint16(b[p:])) != len(e) {
			return nil, errMalformed
		}
		for len(e) >= 4 {
			typ, l := binary.BigEndian.Uint16(e), int(binary.BigEndian.Uint16(e[2:]))
			if len(e) < 4+l {
				return nil, errMalformed
			}
			data := e[4 : 4+l]
			switch typ {
			case 0xff01:
				data, sawRI = ri, true
			case 0x0023:
				data = nil
			}
			add(typ, data)
			e = e[4+l:]
		}
	}
	if !sawRI {
		add(0xff01, ri)
	}
	out = binary.BigEndian.AppendUint16(out, uint16(len(exts)))
	out = append(out, exts...)
	return append([]byte{1, byte(len(out) >> 16), byte(len(out) >> 8), byte(len(out))}, out...), nil
}

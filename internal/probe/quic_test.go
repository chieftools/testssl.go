// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package probe

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	"go.chief.tools/testssl.go/internal/model"
)

// TestQUICCloseToEmptyConnectionID: Google Cloud's load balancers reject a connection with an Initial packet
// whose CONNECTION_CLOSE goes to an empty destination connection ID. s_client ends there ("UDP connection
// succeeded"), and so must the check, rather than wait for QUIC_WAIT.
func TestQUICCloseToEmptyConnectionID(t *testing.T) {
	sc := &Scan{D: NewDialer(), Target: Target{Addr: emptyCIDCloser(t), SNI: "example.com"}}
	s := &model.Server{Service: "HTTP"}
	start := time.Now()
	if err := sc.QUIC(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if s.QUIC != model.QUICFailed || time.Since(start) >= quicWait {
		t.Errorf("%v after %v", s.QUIC, time.Since(start))
	}
}

// emptyCIDCloser answers every client Initial with an Initial to an empty connection ID that closes the
// connection, as Google Cloud's load balancers do ("218:Reject connection").
func emptyCIDCloser(t *testing.T) string {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			p := buf[:n]
			if n < 7 || p[0]&0xb0 != 0x80 { // a long header Initial
				continue
			}
			dcid := p[6 : 6+int(p[5])]
			pc.WriteTo(serverInitialClose(dcid, "218:Reject connection"), addr)
		}
	}()
	return pc.LocalAddr().String()
}

// serverInitialClose is a server Initial packet (RFC 9000, keys of RFC 9001 5.2) with packet number 0 to an
// empty destination connection ID, carrying a CONNECTION_CLOSE.
func serverInitialClose(clientDCID []byte, reason string) []byte {
	expand := func(secret []byte, label string, n int) []byte {
		l := "tls13 " + label
		info := append([]byte{byte(n >> 8), byte(n), byte(len(l))}, l...)
		out, _ := hkdf.Expand(sha256.New, secret, string(append(info, 0)), n)
		return out
	}
	salt := []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
		0xcc, 0xbb, 0x7f, 0x0a}
	initial, _ := hkdf.Extract(sha256.New, clientDCID, salt)
	secret := expand(initial, "server in", 32)
	key, iv, hp := expand(secret, "quic key", 16), expand(secret, "quic iv", 12), expand(secret, "quic hp", 16)

	frame := append([]byte{0x1c, 0x00, 0x00, byte(len(reason))}, reason...)
	for len(frame) < 20 {
		frame = append(frame, 0) // PADDING, for the header protection sample
	}
	scid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	length := 1 + len(frame) + 16 // packet number, payload, AEAD tag
	hdr := []byte{0xc0, 0, 0, 0, 1, 0, byte(len(scid))}
	hdr = append(hdr, scid...)
	hdr = append(hdr, 0x00, 0x40|byte(length>>8), byte(length), 0x00) // no token, length, packet number 0
	blk, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(blk)
	pkt := aead.Seal(append([]byte{}, hdr...), iv, frame, hdr)
	pnOff := len(hdr) - 1
	hpc, _ := aes.NewCipher(hp)
	mask := make([]byte, 16)
	hpc.Encrypt(mask, pkt[pnOff+4:pnOff+20])
	pkt[0] ^= mask[0] & 0x0f
	pkt[pnOff] ^= mask[1]
	return pkt
}

// TestICMPError: the errors a read or write on a connected UDP socket gives for ICMP messages are skipped,
// others are not.
func TestICMPError(t *testing.T) {
	op := func(e error) error { return &net.OpError{Op: "read", Net: "udp", Err: os.NewSyscallError("read", e)} }
	for _, c := range []struct {
		err  error
		want bool
	}{
		{op(syscall.ECONNREFUSED), true},
		{op(syscall.EHOSTUNREACH), true}, // ICMP administratively prohibited, through Docker's NAT
		{op(syscall.EACCES), true},       // ICMPv6 administratively prohibited
		{op(syscall.ENETUNREACH), true},
		{op(syscall.EBADF), false},
		{os.ErrDeadlineExceeded, false},
		{nil, false},
	} {
		if got := icmpError(c.err); got != c.want {
			t.Errorf("%v: %v", c.err, got)
		}
	}
}

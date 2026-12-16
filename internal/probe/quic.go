// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"syscall"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/chieftools/testssl.go/internal/model"
)

// quicWait is QUIC_WAIT, how long sub_quic lets `s_client -quic` run before it kills it.
const quicWait = 3 * time.Second

// QUIC is sub_quic, for HTTP only: `s_client -quic -alpn h3` to the port over UDP. A handshake that gets the
// certificate is "offered"; s_client killed after QUIC_WAIT seconds is "not offered", also when the port
// is closed: OpenSSL's QUIC client carries on after the ICMP error. s_client ending by itself without a
// certificate (the server closed the connection) is "not offered (but UDP connection succeeded)".
func (sc *Scan) QUIC(ctx context.Context, s *model.Server) error {
	if s.Service != "HTTP" {
		return nil
	}
	s.QUIC = sc.quic(ctx)
	return nil
}

func (sc *Scan) quic(ctx context.Context) model.QUICResult {
	c, err := sc.D.dialNetwork(ctx, "udp", sc.Target.Addr)
	if err != nil {
		return model.QUICFailed
	}
	defer c.Close()
	udp, ok := c.(*net.UDPConn)
	if !ok {
		return model.QUICFailed
	}
	ctx, cancel := context.WithTimeout(ctx, quicWait)
	defer cancel()
	tr := &quic.Transport{Conn: connectedUDP{udp}}
	defer tr.Close()
	conf := &tls.Config{NextProtos: []string{"h3"}, ServerName: sc.Target.SNI, InsecureSkipVerify: true}
	qc, err := tr.Dial(ctx, udp.RemoteAddr(), conf, &quic.Config{Versions: []quic.Version{quic.Version1},
		HandshakeIdleTimeout: quicWait})
	switch {
	case err == nil:
		qc.CloseWithError(0, "")
		return model.QUICOffered
	case errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil:
		return model.QUICTimeout
	}
	var idle *quic.IdleTimeoutError
	if errors.As(err, &idle) {
		return model.QUICTimeout
	}
	return model.QUICFailed
}

// connectedUDP is a connected UDP socket, as s_client uses, as a net.PacketConn. It exposes no more than
// net.PacketConn, so quic-go doesn't use the socket's message functions, which can't name an address on a
// connected socket. Reads and writes skip the errors of ICMP port unreachable messages, as OpenSSL does.
type connectedUDP struct{ c *net.UDPConn }

func (u connectedUDP) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, err := u.c.Read(b)
		if errors.Is(err, syscall.ECONNREFUSED) {
			continue
		}
		return n, u.c.RemoteAddr(), err
	}
}
func (u connectedUDP) SetReadBuffer(n int) error  { return u.c.SetReadBuffer(n) }
func (u connectedUDP) SetWriteBuffer(n int) error { return u.c.SetWriteBuffer(n) }

// WriteTo ignores ECONNREFUSED too: the kernel reports a pending ICMP error on whichever call comes next.
func (u connectedUDP) WriteTo(b []byte, _ net.Addr) (int, error) {
	n, err := u.c.Write(b)
	if errors.Is(err, syscall.ECONNREFUSED) {
		return len(b), nil
	}
	return n, err
}

func (u connectedUDP) Close() error                       { return u.c.Close() }
func (u connectedUDP) LocalAddr() net.Addr                { return u.c.LocalAddr() }
func (u connectedUDP) SetDeadline(t time.Time) error      { return u.c.SetDeadline(t) }
func (u connectedUDP) SetReadDeadline(t time.Time) error  { return u.c.SetReadDeadline(t) }
func (u connectedUDP) SetWriteDeadline(t time.Time) error { return u.c.SetWriteDeadline(t) }

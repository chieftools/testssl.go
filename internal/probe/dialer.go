// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package probe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

// Dialer opens the connections of a scan: at most one per MinDelay, each with a deadline of Timeout, and a
// connection that couldn't be made or timed out without any reply is tried again, up to Retries times.
type Dialer struct {
	Timeout  time.Duration
	MinDelay time.Duration
	Retries  int
	// DialContext replaces net.Dialer's, for tests.
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)

	mu    sync.Mutex
	next  time.Time
	conns int
}

// NewDialer returns a Dialer with testssl.go's defaults: 10 s timeout, 2 retries, no delay.
func NewDialer() *Dialer { return &Dialer{Timeout: 10 * time.Second, Retries: 2} }

// Conns is the number of connections opened so far.
func (d *Dialer) Conns() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.conns
}

func (d *Dialer) dial(ctx context.Context, addr string) (net.Conn, error) {
	return d.dialNetwork(ctx, "tcp", addr)
}

// dialNetwork opens a connection of the network ("tcp", "udp"), counted and paced like all.
func (d *Dialer) dialNetwork(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	now := time.Now()
	wait := d.next.Sub(now)
	if wait < 0 {
		wait = 0
	}
	d.next = now.Add(wait + d.MinDelay)
	d.conns++
	d.mu.Unlock()
	if wait > 0 {
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	dial := d.DialContext
	if dial == nil {
		dial = (&net.Dialer{Timeout: d.Timeout}).DialContext
	}
	return dial(ctx, network, addr)
}

// ErrUnreachable means no reply could be had from the server, retries included.
var ErrUnreachable = errors.New("server unreachable")

// ClientHello is a hello to send: Hello (testssl.sh's own) or OpenSSLHello.
type ClientHello interface{ Record() []byte }

// errNoHello: the hello has nothing to offer (an s_client that would fail before connecting).
var errNoHello = errors.New("probe: nothing to offer in the hello")

// decrypter is a hello whose TLS 1.3 reply is decrypted (testssl.sh's "all" modes).
type decrypter interface{ decrypts() bool }

func (h Hello) decrypts() bool  { return h.Version >= VersionTLS13 && strings.Contains(h.Mode, "all") }
func (h Hello) completes() bool { return h.Request != nil }
func (h Hello) request() []byte { return h.Request }

// completer is a hello whose TLS 1.3 handshake is finished, to get a session ticket.
type completer interface{ completes() bool }

// completer12 is a hello whose TLS 1.2 handshake is completed.
type completer12 interface {
	complete12(c net.Conn, r *Reply, ch []byte)
}

// ticketWaiter is a hello with a request whose answer is read on, past HEADER_MAXSLEEP, until a session
// ticket comes.
type ticketWaiter interface{ ticketWait() time.Duration }

// resumer is a hello that may offer a TLS 1.3 PSK and send early data after it.
type resumer interface {
	offeredPSK() []byte
	early(ch []byte) []byte
	second(first []byte, group uint16, cookie, prefix []byte) ([]byte, error)
}

// Hello sends h and returns the reply, answering a HelloRetryRequest with the second hello on the same
// connection. A server that rejects the hello (an alert, or closing the connection) gives a Reply without
// a ServerHello, not an error.
func (d *Dialer) Hello(ctx context.Context, addr string, h ClientHello) (*Reply, error) {
	var last error
	for attempt := 0; attempt <= d.Retries; attempt++ {
		if attempt > 0 {
			select {
			case <-time.After(time.Duration(attempt) * 500 * time.Millisecond):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		r, err := d.hello(ctx, addr, h)
		if err == nil {
			return r, nil
		}
		last = err
		if !retryable(err) {
			break
		}
	}
	return nil, fmt.Errorf("%w: %v", ErrUnreachable, last)
}

type retryErr struct{ error }

func retryable(err error) bool {
	var re retryErr
	return errors.As(err, &re)
}

func (d *Dialer) hello(ctx context.Context, addr string, h ClientHello) (*Reply, error) {
	rec := h.Record()
	if rec == nil {
		return nil, errNoHello
	}
	start := time.Now()
	c, err := d.dial(ctx, addr)
	if err != nil {
		return nil, retryErr{err}
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(d.Timeout))
	out := rec
	if rh, ok := h.(resumer); ok {
		out = append(append([]byte{}, rec...), rh.early(rec[5:])...)
	}
	if _, err := c.Write(out); err != nil {
		return nil, retryErr{err}
	}
	r := &Reply{Alert: -1, started: start}
	err = readReply(c, r)
	transcript := rec[5:]
	if r.hrr && err == nil {
		hrr := r.raw[len(r.raw)-1]
		second, serr := secondHello(rec, r.hrrGroup, r.hrrCookie)
		if rh, ok := h.(resumer); ok && rh.offeredPSK() != nil {
			second, serr = rh.second(rec, r.hrrGroup, r.hrrCookie, append(messageHash(r.Cipher, rec[5:]), hrr...))
		}
		if serr != nil {
			return &Reply{Alert: -1}, nil // testssl.sh gives up as well
		}
		r = &Reply{Alert: -1, Retried: true, sawServer: true, HRRExtensions: r.Extensions, started: start}
		ccs := []byte{0x14, 0x03, 0x03, 0x00, 0x01, 0x01}
		if _, err := c.Write(append(ccs, second...)); err != nil {
			return r, nil
		}
		err = readReply(c, r)
		transcript = append(append(messageHash(r.Cipher, transcript), hrr...), second[5:]...)
	}
	if cp, ok := h.(completer12); ok && err == nil && r.OK() && r.Version <= 0x0303 {
		cp.complete12(c, r, rec[5:])
	}
	if hh, ok := h.(Hello); ok && !hh.Build.Or().Derives(r.Group) {
		// testssl.sh's OpenSSL can't derive the key for its own hello: no decryption, Decrypted stays false
	} else if dh, ok := h.(decrypter); ok && dh.decrypts() && err == nil && r.Version >= 0x0304 && len(r.raw) > 0 {
		// a failure leaves Decrypted false, like testssl.sh's failed parse
		if rh, ok := h.(resumer); ok {
			r.psk = rh.offeredPSK()
		}
		if hh, ok := h.(Hello); ok {
			r.zlib = hh.Build.Or().Zlib
		}
		r.decryptFlight(c, append(append([]byte{}, transcript...), r.raw[0]...))
		if cp, ok := h.(completer); ok && cp.completes() && r.Decrypted {
			var req []byte
			if rq, ok := h.(requester); ok {
				req = rq.request()
			}
			var until time.Time
			if tw, ok := h.(ticketWaiter); ok && tw.ticketWait() > 0 {
				until = start.Add(tw.ticketWait())
			}
			if req != nil {
				r.finish(c, !r.Retried, start.Add(httpWait), req, until)
			} else {
				r.finish(c, !r.Retried, time.Now().Add(ticketWait), nil, time.Time{}) // no ticket is a result too
			}
		}
	}
	if err != nil && !r.OK() && r.Alert < 0 {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() && !r.sawServer {
			return nil, retryErr{err}
		}
		if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) && !isReset(err) && !errors.Is(err, errMalformed) {
			if !r.sawServer {
				return nil, retryErr{err}
			}
		}
	}
	return r, nil
}

// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package probe

import (
	"context"
	"errors"
	"fmt"

	"github.com/chieftools/testssl.go/internal/model"
)

// HTTPOptions are the parts of testssl.sh's HTTP request that come from its command line.
type HTTPOptions struct {
	// Path is URL_PATH, "/" by default.
	Path string
	// Host is NODE, the host name of the URI (or the IP address without one).
	Host string
	// UserAgent is --user-agent, testssl.sh's UA_STD by default.
	UserAgent string
}

// DefaultUserAgent is testssl.sh's UA_STD.
const DefaultUserAgent = "TLS tester from https://testssl.sh/dev/"

// ErrHTTPUnsupported: the server picked a protocol or suite the probe can't finish a handshake with, where
// s_client could.
var ErrHTTPUnsupported = errors.New("HTTP request: handshake not supported by the probe")

// httpRequest is GET_REQ11 without --basicauth and --reqheader.
func httpRequest(o HTTPOptions) []byte {
	return []byte("GET " + o.Path + " HTTP/1.1\r\nHost: " + o.Host + "\r\nUser-Agent: " + o.UserAgent +
		"\r\nAccept-Encoding: identity\r\nAccept: */*\r\nConnection: Close\r\n\r\n")
}

// HTTP makes the request of service_detection and run_http_header: `s_client -quiet -ign_eof` (with
// OPTIMAL_PROTO, which is empty when s_client connects without a protocol option, so s_client_options gives
// it all suites at @SECLEVEL=0) with GET_REQ11 on stdin. testssl.sh sends it three times (once to detect
// the service, then in the background and again in the foreground for the time); the answers are the same,
// so testssl.go sends it once. With a required client certificate testssl.sh skips it.
func (sc *Scan) HTTP(ctx context.Context, s *model.Server, o HTTPOptions) error {
	sc.mark(s)
	if s.ClientAuth == "required" {
		s.HTTP = nil
		return nil
	}
	if o.Path == "" {
		o.Path = "/"
	}
	if o.Host == "" {
		o.Host = sc.Target.SNI
	}
	if o.UserAgent == "" {
		o.UserAgent = DefaultUserAgent
	}
	r, err := sc.httpExchange(ctx, httpRequest(o))
	if err != nil {
		return err
	}
	resp := &model.HTTPResponse{Path: o.Path, Chain: r.Certs}
	s.HTTP = resp
	switch {
	case r.App != nil:
		resp.Raw = r.App.Data
		resp.Now = r.App.End.Unix()
		if r.App.TimedOut {
			// wait_kill: HAD_SLEPT counts the tenths it slept, then NOW_TIME = now - HAD_SLEPT/10
			resp.Slept = int(httpWait.Seconds())
			resp.Now -= int64(resp.Slept)
		}
	default:
		return httpUnsupported(r)
	}
	return nil
}

// httpExchange sends req as `s_client $OPTIMAL_PROTO -quiet -ign_eof` does with it on stdin, and reads the
// answer for at most HEADER_MAXSLEEP from the start of the connection (wait_kill), into the reply's App.
func (sc *Scan) httpExchange(ctx context.Context, req []byte) (*Reply, error) {
	h := sc.plainHello()
	h.Complete, h.Request = true, req
	return sc.send(ctx, handshake12Hello{OpenSSLHello: h, out: &hs12{}})
}

// httpUnsupported is nil for a reply without application data that s_client wouldn't have had any for
// either (no handshake), else ErrHTTPUnsupported.
func httpUnsupported(r *Reply) error {
	switch {
	case r.App != nil, !r.OK():
		return nil
	case r.Version >= 0x0304 && !r.Decrypted, r.Version <= 0x0303 && !canComplete12(r):
		return fmt.Errorf("%w (version %#04x, suite %#04x)", ErrHTTPUnsupported, r.Version, r.Cipher)
	}
	return nil
}

// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package probe

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWinshockVerdict(t *testing.T) {
	for _, tc := range []struct{ body, want string }{
		{"<html>\nServer: Microsoft-IIS/8.5\n</html>", "CRITICAL probably vulnerable (NOT OK)  - check patches locally to confirm"},
		{"server:   Microsoft-IIS/8.0 beta\n", "CRITICAL likely vulnerable (NOT OK)  - check patches locally to confirm"},
		{"SERVER: Microsoft-IIS/8x5", "CRITICAL probably vulnerable (NOT OK)  - check patches locally to confirm"}, // =~ takes . as any
		{"Server: Microsoft-IIS/8.0\nServer: Microsoft-IIS/8.5", "CRITICAL probably vulnerable (NOT OK)  - check patches locally to confirm"},
		{" Server: Microsoft-IIS/8.5", "OK not vulnerable"}, // grep '^Server:'
		{"Microsoft-IIS/8.5", "OK not vulnerable"},
		{"", "OK not vulnerable"},
	} {
		v := winshockVerdict([]byte(tc.body))
		if got := v.Severity + " " + v.Finding; got != tc.want {
			t.Errorf("%q: %q, want %q", tc.body, got, tc.want)
		}
	}
}

// curl saves only the body, so the server's own Server header doesn't count; it follows no redirect.
func TestWinshockBody(t *testing.T) {
	var ua, accept, enc string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ua, accept, enc = r.UserAgent(), r.Header.Get("Accept"), r.Header.Get("Accept-Encoding")
		w.Header().Set("Server", "Microsoft-IIS/8.5")
		fmt.Fprintln(w, "Server: Microsoft-IIS/8.0")
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	d := NewDialer()
	sc := &Scan{D: d}
	v, err := sc.winshock(context.Background(), HTTPOptions{Host: addr, UserAgent: DefaultUserAgent})
	if err != nil || v.Finding != "likely vulnerable (NOT OK)  - check patches locally to confirm" {
		t.Errorf("%v %v", v, err)
	}
	if ua != DefaultUserAgent || accept != "*/*" || enc != "" || d.Conns() != 1 {
		t.Errorf("request: UA %q, Accept %q, Accept-Encoding %q, %d connections", ua, accept, enc, d.Conns())
	}
	redirect := httptest.NewServer(http.RedirectHandler(srv.URL, http.StatusFound))
	defer redirect.Close()
	if v, _ := sc.winshock(context.Background(), HTTPOptions{Host: strings.TrimPrefix(redirect.URL, "http://"),
		UserAgent: DefaultUserAgent}); v.Finding != "not vulnerable" {
		t.Errorf("followed a redirect: %v", v)
	}
	if body := sc.httpBody(context.Background(), "127.0.0.1:1", DefaultUserAgent); body != nil {
		t.Errorf("closed port: %q", body)
	}
}

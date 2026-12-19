// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package probe

import (
	"bytes"
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go.chief.tools/testssl.go/internal/model"
	"go.chief.tools/testssl.go/internal/ossl"
)

// TestHTTPGoServer sends testssl.sh's request over TLS 1.3, and over TLS 1.2, 1.1 and 1.0 with each kind of
// record protection, and reads the answer.
func TestHTTPGoServer(t *testing.T) {
	for _, tc := range []struct {
		name  string
		max   uint16
		suite uint16
		build *ossl.Build // OpenSSL35 when nil; 3DES needs Bad102, whose hello offers it
	}{
		{"TLS 1.3", tls.VersionTLS13, 0, nil},
		{"TLS 1.2 AES-GCM", tls.VersionTLS12, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, nil},
		{"TLS 1.2 ChaCha20", tls.VersionTLS12, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, nil},
		{"TLS 1.2 AES-CBC", tls.VersionTLS12, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, nil},
		{"TLS 1.2 RSA key exchange", tls.VersionTLS12, tls.TLS_RSA_WITH_AES_256_GCM_SHA384, nil},
		{"TLS 1.2 3DES", tls.VersionTLS12, tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA, ossl.Bad102},
		{"TLS 1.1 AES-CBC", tls.VersionTLS11, tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA, nil},
		{"TLS 1.1 3DES", tls.VersionTLS11, tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA, ossl.Bad102},
		{"TLS 1.0 AES-CBC", tls.VersionTLS10, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, nil},
		{"TLS 1.0 AES-CBC, 1.0.2-bad", tls.VersionTLS10, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, ossl.Bad102},
		{"TLS 1.0 RSA key exchange", tls.VersionTLS10, tls.TLS_RSA_WITH_AES_128_CBC_SHA, nil},
		{"TLS 1.0 3DES", tls.VersionTLS10, tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA, ossl.Bad102},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got *http.Request
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got = r
				w.Header().Set("Strict-Transport-Security", "max-age=31536000")
				w.Write([]byte("<html>" + strings.Repeat("x", 40000) + "</html>"))
			}))
			srv.TLS = &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tc.max}
			if tc.suite != 0 {
				srv.TLS.CipherSuites = []uint16{tc.suite}
			}
			srv.StartTLS()
			defer srv.Close()
			build := tc.build
			if build == nil {
				build = ossl.OpenSSL35
			}
			sc := &Scan{D: NewDialer(), Target: Target{Addr: srv.Listener.Addr().String(), SNI: "example.com"}, OpenSSL: build}
			s := &model.Server{}
			before := time.Now().Unix()
			if err := sc.HTTP(context.Background(), s, HTTPOptions{UserAgent: "CertChiefBot/1.0"}); err != nil {
				t.Fatal(err)
			}
			resp := s.HTTP
			if resp == nil || !bytes.HasPrefix(resp.Raw, []byte("HTTP/1.1 200 OK\r\n")) ||
				!bytes.Contains(resp.Raw, []byte("\r\nStrict-Transport-Security: max-age=31536000\r\n")) ||
				!bytes.HasSuffix(resp.Raw, []byte("</html>\r\n0\r\n\r\n")) {
				t.Fatalf("answer %.200q", resp.Raw)
			}
			if resp.Slept != 0 || resp.Now < before || resp.Path != "/" {
				t.Errorf("now %d slept %d path %q", resp.Now, resp.Slept, resp.Path)
			}
			if got == nil || got.Host != "example.com" || got.UserAgent() != "CertChiefBot/1.0" ||
				got.Header.Get("Accept-Encoding") != "identity" || !got.Close {
				t.Errorf("request %+v", got)
			}
			if sc.D.Conns() != 1 {
				t.Errorf("%d connections", sc.D.Conns())
			}
		})
	}
}

// TestHTTPOwnServiceTLS13Only: with an OpenSSL without TLS 1.3, s_client can't connect to a TLS 1.3-only
// server, so run_http_header gets nothing, but service_detection sends its request after testssl.sh's own
// TLS 1.3 hello and keeps the first application data record of the answer.
func TestHTTPOwnServiceTLS13Only(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html>" + strings.Repeat("x", 40000) + "</html>"))
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	defer srv.Close()
	for _, tc := range []struct {
		build *ossl.Build
		own   bool
	}{{ossl.Bad102, true}, {ossl.OpenSSL35, false}} {
		sc := &Scan{D: NewDialer(), Target: Target{Addr: srv.Listener.Addr().String(), SNI: "example.com"}, OpenSSL: tc.build}
		s := &model.Server{Protocols: map[model.Protocol]model.Offer{model.TLS13: model.Offered, model.TLS12: model.NotOffered}}
		if err := sc.HTTP(context.Background(), s, HTTPOptions{}); err != nil {
			t.Fatal(err)
		}
		resp := s.HTTP
		if resp.OwnService != tc.own {
			t.Fatalf("%s: own service %v", tc.build.Version, resp.OwnService)
		}
		if !tc.own {
			continue
		}
		if len(resp.Raw) != 0 || !bytes.HasPrefix(resp.Service, []byte("HTTP/1.1 200 OK\r\n")) || len(resp.Service) > 1<<14 {
			t.Errorf("raw %d bytes, service %d bytes %.40q", len(resp.Raw), len(resp.Service), resp.Service)
		}
		if sc.D.Conns() != 2 {
			t.Errorf("%d connections", sc.D.Conns())
		}
	}
}

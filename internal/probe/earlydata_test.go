// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package probe

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"go.chief.tools/testssl.go/internal/model"
	"go.chief.tools/testssl.go/internal/ossl"
)

// TestEarlyDataSlowTickets: a server whose session tickets come later than HEADER_MAXSLEEP after the
// handshake (Cloudflare sends them with the answer, which a slow origin delays). s_client reads until the
// server closes, so testssl.sh gets the session; so must the check.
func TestEarlyDataSlowTickets(t *testing.T) {
	if testing.Short() {
		t.Skip("waits past HEADER_MAXSLEEP")
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}))
	// a server that asks for a client certificate can't send its tickets before the client's Finished
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequestClientCert}
	srv.StartTLS()
	defer srv.Close()
	addr := delayAfterHandshake(t, srv.Listener.Addr().String(), httpWait+time.Second)

	for _, build := range []*ossl.Build{ossl.Bad102, ossl.OpenSSL35} {
		sc := &Scan{D: NewDialer(), Target: Target{Addr: addr, SNI: "example.com"}, OpenSSL: build}
		s := &model.Server{SessionIDs: true, Protocols: map[model.Protocol]model.Offer{model.TLS13: model.Offered},
			Probes: map[string]model.Verdict{}}
		if err := sc.earlyData(context.Background(), s); err != nil {
			t.Fatal(err)
		}
		if got := s.Probes["early_data"]; got.Finding != "No early data" {
			t.Errorf("%s: %+v", build.Name, got)
		}
	}
}

// delayAfterHandshake proxies to target, holding back what the server sends after the client's second
// flight (its Finished, with the request) for delay.
func delayAfterHandshake(t *testing.T, target string, delay time.Duration) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				u, err := net.Dial("tcp", target)
				if err != nil {
					return
				}
				defer u.Close()
				var mu sync.Mutex
				flights := 0
				go func() {
					buf := make([]byte, 1<<16)
					for {
						n, err := c.Read(buf)
						if n > 0 {
							mu.Lock()
							flights++
							mu.Unlock()
							u.Write(buf[:n])
						}
						if err != nil {
							return
						}
					}
				}()
				buf := make([]byte, 1<<16)
				delayed := false
				for {
					n, err := u.Read(buf)
					mu.Lock()
					late := flights >= 2
					mu.Unlock()
					if late && !delayed {
						delayed = true
						time.Sleep(delay)
					}
					if n > 0 {
						c.Write(buf[:n])
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	return ln.Addr().String()
}

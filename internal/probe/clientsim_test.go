// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509/pkix"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/chieftools/testssl.go/internal/clientsim"
	"github.com/chieftools/testssl.go/internal/model"
	"github.com/chieftools/testssl.go/internal/ossl"
	"github.com/chieftools/testssl.go/internal/testcert"
)

func TestSimHello(t *testing.T) {
	for _, c := range clientsim.Current() {
		rec := mustHex(t, c.HandshakeHex)
		for _, sni := range []string{"lab.test", ""} {
			out, err := simHello(rec, sni)
			if err != nil {
				t.Fatalf("%s: %v", c.Short, err)
			}
			h, err := clientsim.ParseHello(strings.ToLower(hexOf(out)))
			if err != nil {
				t.Fatalf("%s: %v", c.Short, err)
			}
			orig, _ := clientsim.ParseHello(c.HandshakeHex)
			if h.HasSNI != (sni != "" && orig.HasSNI) || len(h.Extensions) != len(orig.Extensions)-boolInt(orig.HasSNI && sni == "") {
				t.Errorf("%s, SNI %q: SNI %v, %d extensions (recorded %d)", c.Short, sni, h.HasSNI, len(h.Extensions), len(orig.Extensions))
			}
			if out[1] != rec[1] || out[2] != rec[2] {
				t.Errorf("%s: record version %x, recorded %x", c.Short, out[1:3], rec[1:3])
			}
		}
	}
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// TestClientSim checks that the clients ClientSim doesn't replay get what they get when replayed.
func TestClientSim(t *testing.T) {
	now := time.Now()
	ca := testcert.NewCA(t, pkix.Name{CommonName: "Test CA"}, now)
	rsaKey := testcert.RSAKey(t, 2048)
	rsaCert := tls.Certificate{Certificate: [][]byte{ca.Issue(t, testcert.Leaf("example.com", now.Add(-time.Hour), now.Add(time.Hour)), rsaKey)}, PrivateKey: rsaKey}
	for _, tc := range []struct {
		name string
		cfg  *tls.Config
	}{
		{"default", &tls.Config{}},
		{"curve order, TLS 1.2", &tls.Config{MaxVersion: tls.VersionTLS12, CurvePreferences: []tls.CurveID{tls.CurveP384, tls.CurveP256, tls.X25519}}},
		{"RSA, TLS 1.0 to 1.2", &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS12, Certificates: []tls.Certificate{rsaCert},
			CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, tls.TLS_RSA_WITH_AES_256_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384}}},
		{"P-384 key shares", &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.CurveP384, tls.X25519}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr := goServer(t, tc.cfg)
			d := NewDialer()
			d.Timeout = 5 * time.Second
			sc := &Scan{D: d, Target: Target{Addr: addr, SNI: "example.com"}, OpenSSL: ossl.OpenSSL35}
			s := &model.Server{Service: "HTTP"}
			ctx := context.Background()
			if err := sc.Ciphers(ctx, s); err != nil {
				t.Fatal(err)
			}
			if err := sc.FS(ctx, s); err != nil {
				t.Fatal(err)
			}
			before := d.Conns()
			n, err := sc.ClientSim(ctx, s)
			if err != nil {
				t.Fatal(err)
			}
			if d.Conns()-before != n {
				t.Errorf("%d connections, %d handshakes", d.Conns()-before, n)
			}
			clients := clientsim.Clients(s.Service)
			if n >= len(clients)/2 {
				t.Errorf("%d handshakes for %d clients", n, len(clients))
			}
			connected := 0
			for _, c := range clients {
				want, err := sc.replayClient(ctx, c)
				if err != nil {
					t.Fatal(err)
				}
				want = clientsim.Check(c, want)
				if got := s.ClientSims[c.Short]; clientsim.Finding(got) != clientsim.Finding(want) {
					t.Errorf("%s: %q, replayed %q", c.Short, clientsim.Finding(got), clientsim.Finding(want))
				}
				if want.Connects {
					connected++
				}
			}
			if connected == 0 {
				t.Error("no client connected")
			}
			t.Logf("%d handshakes for %d clients, %d connect", n, len(clients), connected)
		})
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func hexOf(b []byte) string { return hex.EncodeToString(b) }

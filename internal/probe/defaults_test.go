// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package probe

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"slices"
	"testing"
	"time"

	"github.com/chieftools/testssl.go/internal/model"
	"github.com/chieftools/testssl.go/internal/ossl"
	"github.com/chieftools/testssl.go/internal/testcert"
)

func TestExtList(t *testing.T) {
	var l extList
	l.add("key share", 51)
	l.add("server name", 0)
	l.add("extended master secret", 23) // s_client's name, renamed
	l.add("supported versions", 43)
	l.add("server name", 0) // twice
	l.add("unknown", 50)
	l.add("unknown", 44) // a substring match only for the same number
	want := []string{"server name/#0", "extended main secret/#23", "supported versions/#43", "unknown/#44", "unknown/#50", "key share/#51"}
	if !slices.Equal(l, want) {
		t.Errorf("got %q\nwant %q", l, want)
	}
	if !l.has("key share") || l.has("session ticket") {
		t.Errorf("has")
	}
}

// defaultsScan runs the protocol, certificate and server defaults probes against addr.
func defaultsScan(t *testing.T, addr string, b *ossl.Build) (*model.Server, int) {
	t.Helper()
	d := NewDialer()
	d.Timeout = 5 * time.Second
	sc := &Scan{D: d, Target: Target{Addr: addr, SNI: "example.com"}, OpenSSL: b}
	s := &model.Server{}
	ctx := context.Background()
	if err := sc.Ciphers(ctx, s); err != nil {
		t.Fatal(err)
	}
	if err := sc.Certs(ctx, s); err != nil {
		t.Fatal(err)
	}
	before := d.Conns()
	if err := sc.Defaults(ctx, s); err != nil {
		t.Fatal(err)
	}
	return s, d.Conns() - before
}

func TestDefaultsGoServer(t *testing.T) {
	now := time.Now()
	ca := testcert.NewCA(t, pkix.Name{CommonName: "Client CA", Organization: []string{"Test, Inc."}}, now)
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	verdict := func(s *model.Server, id string) string { return s.Probes[id].Finding }
	for _, tc := range []struct {
		name                  string
		build                 *ossl.Build // nil: 3.5.9
		cfg                   *tls.Config
		lifetime              int
		sessionIDs            bool
		byTicket, byID, early string
		clientAuth            string
		cas                   []string
		exts                  []string // a few that must be there
	}{
		{name: "TLS 1.3", cfg: &tls.Config{MinVersion: tls.VersionTLS12},
			lifetime: 7 * 24 * 3600, sessionIDs: true, byTicket: "supported", byID: "supported", early: "No early data",
			clientAuth: "none", exts: []string{"supported versions/#43", "key share/#51", "extended main secret/#23"}},
		// crypto/tls sends TLS 1.2 tickets with a lifetime hint of 0, which s_client doesn't print: no
		// TLS_TICKETS, so testssl.sh doesn't try them. The session ID is the hash of the ticket, which crypto/tls
		// can't resume.
		{name: "TLS 1.2", cfg: &tls.Config{MaxVersion: tls.VersionTLS12},
			sessionIDs: true, byTicket: "not supported", byID: "not supported", early: "No TLS 1.3 offered",
			clientAuth: "none", exts: []string{"session ticket/#35", "renegotiation info/#65281"}},
		{name: "TLS 1.2 without tickets", cfg: &tls.Config{MaxVersion: tls.VersionTLS12, SessionTicketsDisabled: true},
			clientAuth: "none", byTicket: "not supported"},
		{name: "TLS 1.2 client certificate required", cfg: &tls.Config{MaxVersion: tls.VersionTLS12,
			ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool},
			clientAuth: "required", cas: []string{`CN=Client CA,O=Test\, Inc.`}, byTicket: "not supported"},
		{name: "TLS 1.3 client certificate requested", cfg: &tls.Config{MinVersion: tls.VersionTLS13,
			ClientAuth: tls.RequestClientCert},
			lifetime: 7 * 24 * 3600, sessionIDs: true, byTicket: "supported", byID: "supported", early: "No early data",
			clientAuth: "optional", cas: []string{"empty"}},
		// 1.0.2-bad's s_client stops at TLS 1.2, where a rejected empty certificate fails the handshake
		{name: "1.0.2 TLS 1.3 client certificate required", build: ossl.Bad102, cfg: &tls.Config{MinVersion: tls.VersionTLS12,
			ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool},
			clientAuth: "required", cas: []string{`CN=Client CA,O=Test\, Inc.`}, byTicket: "not supported"},
		{name: "3.5.9 TLS 1.3 client certificate required", cfg: &tls.Config{MinVersion: tls.VersionTLS12,
			ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool},
			clientAuth: "optional", cas: []string{`CN=Client CA,O=Test\, Inc.`}, byTicket: "not supported"},
		// its s_client sessions are TLS 1.2, as in the TLS 1.2 case; the early data test runs OPENSSL2 (3.5.9)
		{name: "1.0.2 TLS 1.3", build: ossl.Bad102, cfg: &tls.Config{MinVersion: tls.VersionTLS12},
			sessionIDs: true, byTicket: "not supported", byID: "not supported", early: "No early data",
			clientAuth: "none", exts: []string{"supported versions/#43", "key share/#51", "extended main secret/#23"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := tc.build
			if b == nil {
				b = ossl.OpenSSL35
			}
			s, conns := defaultsScan(t, goServer(t, tc.cfg), b)
			t.Logf("%d connections; extensions %q; probes %v", conns, s.Extensions, s.Probes)
			if s.TicketLifetime != tc.lifetime || s.SessionTicket != (tc.lifetime > 0) || s.SessionIDs != tc.sessionIDs {
				t.Errorf("ticket %v lifetime %d session IDs %v", s.SessionTicket, s.TicketLifetime, s.SessionIDs)
			}
			if got := verdict(s, "sessionresumption_ticket"); got != tc.byTicket {
				t.Errorf("resumption by ticket %q, want %q", got, tc.byTicket)
			}
			if got := verdict(s, "sessionresumption_ID"); got != tc.byID {
				t.Errorf("resumption by ID %q, want %q", got, tc.byID)
			}
			if got := verdict(s, "early_data"); got != tc.early {
				t.Errorf("early data %q, want %q", got, tc.early)
			}
			if s.ClientAuth != tc.clientAuth || !slices.Equal(s.ClientAuthCAs, tc.cas) {
				t.Errorf("client auth %q CAs %q", s.ClientAuth, s.ClientAuthCAs)
			}
			for _, e := range tc.exts {
				if !slices.Contains(s.Extensions, e) {
					t.Errorf("extension %q missing", e)
				}
			}
			// crypto/tls's server random is random throughout
			if ts := verdict(s, "TLS_timestamp"); ts != "random" {
				t.Errorf("TLS_timestamp %q", ts)
			}
			if conns > 8 {
				t.Errorf("%d connections", conns)
			}
		})
	}
}

// TestHandshake12 completes TLS 1.2 handshakes with each kind of key exchange and record protection, and
// resumes them by ticket.
func TestHandshake12(t *testing.T) {
	now := time.Now()
	ca := testcert.NewCA(t, pkix.Name{CommonName: "Test CA"}, now)
	rsaKey := testcert.RSAKey(t, 2048)
	rsaCert := tls.Certificate{Certificate: [][]byte{ca.Issue(t, testcert.Leaf("example.com", now.Add(-time.Hour), now.Add(time.Hour)), rsaKey)}, PrivateKey: rsaKey}
	for _, tc := range []struct {
		name  string
		suite uint16
		rsa   bool
	}{
		{"ECDHE-ECDSA-AES128-GCM-SHA256", tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, false},
		{"ECDHE-ECDSA-AES256-GCM-SHA384", tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, false},
		{"ECDHE-ECDSA-CHACHA20-POLY1305", tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, false},
		{"ECDHE-ECDSA-AES128-SHA", tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, false},
		{"ECDHE-RSA-AES256-SHA", tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA, true},
		{"AES128-GCM-SHA256", tls.TLS_RSA_WITH_AES_128_GCM_SHA256, true},
		{"AES128-SHA", tls.TLS_RSA_WITH_AES_128_CBC_SHA, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &tls.Config{MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tc.suite}}
			if tc.rsa {
				cfg.Certificates = []tls.Certificate{rsaCert}
			}
			sc := &Scan{D: NewDialer(), Target: Target{Addr: goServer(t, cfg), SNI: "example.com"}, OpenSSL: ossl.OpenSSL35}
			hs, err := sc.handshake12(context.Background(), handshake12Opts{})
			if err != nil {
				t.Fatal(err)
			}
			// crypto/tls's TLS 1.2 tickets have a lifetime hint of 0
			if !hs.completed || hs.version != 0x0303 || len(hs.ticket) == 0 || hs.lifetime != 0 {
				t.Fatalf("completed %v version %#x ticket %d bytes lifetime %d", hs.completed, hs.version, len(hs.ticket), hs.lifetime)
			}
			v, err := sc.resume12(context.Background(), false)
			if err != nil || v != resumeSupported {
				t.Errorf("resumption by ticket: %v %v", v, err)
			}
		})
	}
}

// TestHandshake10 completes TLS 1.0 and 1.1 handshakes (s_client without a protocol option against a server
// that stops there), with TLS 1.0's PRF and, for TLS 1.0, chained CBC IVs; 3DES with 1.0.2-bad's hello.
func TestHandshake10(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version uint16
		suite   uint16
		build   *ossl.Build
	}{
		{"TLS 1.1 ECDHE-ECDSA-AES256-SHA", tls.VersionTLS11, tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA, ossl.OpenSSL35},
		{"TLS 1.0 ECDHE-ECDSA-AES128-SHA", tls.VersionTLS10, tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, ossl.OpenSSL35},
		{"TLS 1.0 ECDHE-ECDSA-AES128-SHA, 1.0.2-bad", tls.VersionTLS10, tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, ossl.Bad102},
		{"TLS 1.1 ECDHE-RSA-DES-CBC3-SHA", tls.VersionTLS11, tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA, ossl.Bad102},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &tls.Config{MinVersion: tc.version, MaxVersion: tc.version, CipherSuites: []uint16{tc.suite}}
			if tc.suite == tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA {
				now := time.Now()
				ca := testcert.NewCA(t, pkix.Name{CommonName: "Test CA"}, now)
				key := testcert.RSAKey(t, 2048)
				cfg.Certificates = []tls.Certificate{{Certificate: [][]byte{ca.Issue(t, testcert.Leaf("example.com", now.Add(-time.Hour), now.Add(time.Hour)), key)}, PrivateKey: key}}
			}
			sc := &Scan{D: NewDialer(), Target: Target{Addr: goServer(t, cfg), SNI: "example.com"}, OpenSSL: tc.build}
			o := handshake12Opts{rangeHello: true}
			hs, err := sc.handshake12(context.Background(), o)
			if err != nil {
				t.Fatal(err)
			}
			if !hs.completed || hs.version != tc.version || len(hs.ticket) == 0 {
				t.Fatalf("completed %v version %#x ticket %d bytes", hs.completed, hs.version, len(hs.ticket))
			}
			id, ticket := hs.session()
			h := sc.hello12(o)
			h.SessionID, h.TicketData = id, ticket
			r, err := sc.send(context.Background(), h)
			if err != nil || !bytes.Equal(r.SessionID, id) {
				t.Errorf("resumption by ticket: session ID %x, want %x (%v)", r.SessionID, id, err)
			}
		})
	}
}

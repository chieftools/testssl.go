// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package probe

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509/pkix"
	"net"
	"testing"
	"time"

	"github.com/chieftools/testssl.go/internal/ciphers"
	"github.com/chieftools/testssl.go/internal/model"
	"github.com/chieftools/testssl.go/internal/ossl"
	"github.com/chieftools/testssl.go/internal/testcert"
)

// goServer runs a crypto/tls server on localhost and returns its address.
func goServer(t *testing.T, cfg *tls.Config) string {
	t.Helper()
	now := time.Now()
	ca := testcert.NewCA(t, pkix.Name{CommonName: "Test CA"}, now)
	key := testcert.ECKey(t)
	der := ca.Issue(t, testcert.Leaf("example.com", now.Add(-time.Hour), now.Add(time.Hour)), key)
	if cfg.Certificates == nil {
		cfg.Certificates = []tls.Certificate{{Certificate: [][]byte{der, ca.Cert.Raw}, PrivateKey: key}}
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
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
				c.SetDeadline(time.Now().Add(5 * time.Second))
				c.(*tls.Conn).Handshake()
				c.Close()
			}()
		}
	}()
	return ln.Addr().String()
}

func TestHelloRecord(t *testing.T) {
	// TLS 1.2 with an ECC suite: the long curve list, no key share
	rec := Hello{Version: VersionTLS12, Ciphers: []uint16{0xc02b, 0x009c, SCSVRenegotiation}, SNI: "example.com"}.Record()
	if !bytes.Equal(rec[:3], []byte{0x16, 0x03, 0x01}) || rec[9] != 0x03 || rec[10] != 0x03 {
		t.Fatalf("header % x", rec[:11])
	}
	if len(rec) != 217 {
		t.Errorf("record length %d, want 217 (not padded below 256 bytes)", len(rec))
	}
	// a hello of 256 to 511 bytes is padded to 512 (the handshake message, its header included)
	many := candidates(model.TLS12)[:60]
	rec = Hello{Version: VersionTLS12, Ciphers: many, SNI: "example.com"}.Record()
	if n := len(rec) - 5; n != 512 {
		t.Errorf("padded hello is %d bytes, want 512", n)
	}
	// TLS 1.3 without ECC suites: key shares for X25519 and P-256
	rec = Hello{Version: VersionTLS13, Ciphers: []uint16{0x1301, 0x1302, SCSVRenegotiation}, Mode: "ephemeralkey"}.Record()
	ks := findExtension(rec[9+2+32+1+32+2+6+2+2:], 0x0033)
	if ks == nil || ks[2] != 0x00 || ks[3] != 0x1d {
		t.Fatalf("key share % x", ks)
	}
	second, err := secondHello(rec, 0x11ec, extension(0x002c, []byte{0, 2, 0xab, 0xcd}))
	if err != nil {
		t.Fatal(err)
	}
	if second[2] != 0x03 || !bytes.Contains(second, []byte{0x00, 0x2c, 0x00, 0x04, 0x00, 0x02, 0xab, 0xcd}) {
		t.Errorf("second hello lacks record version 0303 or the cookie")
	}
}

func TestScanGoServer(t *testing.T) {
	addr := goServer(t, &tls.Config{MinVersion: tls.VersionTLS12})
	d := NewDialer()
	d.Timeout = 5 * time.Second
	sc := &Scan{D: d, Target: Target{Addr: addr, SNI: "example.com"}}
	s := &model.Server{}
	if err := sc.Ciphers(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	for p, want := range map[model.Protocol]model.Offer{
		model.SSLv3: model.NotOffered, model.TLS10: model.NotOffered, model.TLS11: model.NotOffered,
		model.TLS12: model.Offered, model.TLS13: model.Offered,
	} {
		if s.Protocols[p] != want {
			t.Errorf("%s: %v, want %v", p.Name(), s.Protocols[p], want)
		}
	}
	for _, c := range s.Ciphers {
		t.Logf("%s x%s %s %d", c.Protocol.Name(), c.Code, c.KxAlgo, c.KxBits)
	}
	t.Logf("order %v, %d connections", s.Order, d.Conns())
	var tls13 []string
	for _, c := range s.CiphersFor(model.TLS13) {
		tls13 = append(tls13, c.Code)
	}
	if len(tls13) != 3 {
		t.Errorf("TLS 1.3 suites %v, want 3", tls13)
	}
	if len(s.CiphersFor(model.TLS12)) == 0 {
		t.Errorf("no TLS 1.2 suites")
	}
	for _, c := range s.Ciphers {
		if c.Protocol == model.TLS13 && (c.KxAlgo == "") {
			t.Errorf("TLS 1.3 suite without key exchange: %+v", c)
		}
	}
}

func TestSSLv2(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 1024)
		c.Read(buf)
		// SERVER-HELLO with a 3 byte "certificate" and two cipher specs
		body := []byte{4, 0, 1, 0, 2, 0, 3, 0, 6, 0, 16, 0xaa, 0xbb, 0xcc, 0x07, 0x00, 0xc0, 0x01, 0x00, 0x80}
		body = append(body, make([]byte, 16)...)
		c.Write(append([]byte{0x80 | byte(len(body)>>8), byte(len(body))}, body...))
	}()
	d := NewDialer()
	r, err := d.SSLv2(context.Background(), ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if !r.Offered || len(r.Specs) != 2 || ciphersCode(r.Specs[0]) != "0700c0" {
		t.Errorf("reply %+v", r)
	}
	if h := SSLv2Hello(sslv2Ciphers()); h[2] != 0x01 || h[3] != 0x00 || h[4] != 0x02 {
		t.Errorf("hello % x", h[:5])
	}
}

func ciphersCode(b []byte) string { return ciphers.CodeOf(b) }

// The TLS 1.3 reply of an "all+" hello is decrypted with testssl.sh's static keys, also after a
// HelloRetryRequest and with hybrid post-quantum groups. With OpenSSL 1.0.2-bad testssl.sh offers only the
// groups it can derive a key with, so a server with only X25519 fails the handshake.
func TestDecryptTLS13(t *testing.T) {
	for _, tc := range []struct {
		name  string
		build *ossl.Build
		curve tls.CurveID
		group uint16
		retry bool
	}{
		{"X25519", ossl.OpenSSL35, tls.X25519, 0x1d, false},
		{"P-256", ossl.OpenSSL35, tls.CurveP256, 0x17, false},
		{"P-384 after HRR", ossl.OpenSSL35, tls.CurveP384, 0x18, true},
		{"X25519MLKEM768 after HRR", ossl.OpenSSL35, tls.X25519MLKEM768, 0x11ec, true},
		{"SecP256r1MLKEM768 after HRR", ossl.OpenSSL35, tls.SecP256r1MLKEM768, 0x11eb, true},
		{"1.0.2 P-384", ossl.Bad102, tls.CurveP384, 0x18, false},
		{"1.0.2 X25519", ossl.Bad102, tls.X25519, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr := goServer(t, &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tc.curve}})
			h := Hello{Version: VersionTLS13, Ciphers: tls13CipherList, Mode: "all+", SNI: "example.com", Build: tc.build}
			r, err := NewDialer().Hello(context.Background(), addr, h)
			if err != nil {
				t.Fatal(err)
			}
			if r.Group != tc.group || r.Retried != tc.retry {
				t.Errorf("group %#x retried %v, want %#x %v", r.Group, r.Retried, tc.group, tc.retry)
			}
			if tc.group == 0 {
				if r.OK() || r.Decrypted {
					t.Errorf("handshake ok %v, decrypted %v", r.OK(), r.Decrypted)
				}
				return
			}
			if !r.Decrypted || r.SigAlg != 0x0403 || len(r.Certs) != 2 {
				t.Errorf("decrypted %v, sigalg %#x, %d certificates", r.Decrypted, r.SigAlg, len(r.Certs))
			}
			if sigAlgName(r.SigAlg) != "ECDSA+SHA256" {
				t.Errorf("name %q", sigAlgName(r.SigAlg))
			}
		})
	}
}

func TestCompleteTLS13(t *testing.T) {
	for _, tc := range []struct {
		name string
		auth tls.ClientAuthType
	}{
		{"no client auth", tls.NoClientCert},
		{"client certificate requested", tls.RequestClientCert},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr := goServer(t, &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tc.auth})
			h := OpenSSLHello{Build: ossl.OpenSSL35, Version: VersionTLS13, Ciphers: osslTLS13Only, SigAlgs: []uint16{0x0403, 0x0503, 0x0603},
				Status: true, SNI: "example.com", Complete: true}
			r, err := NewDialer().Hello(context.Background(), addr, h)
			if err != nil {
				t.Fatal(err)
			}
			if !r.Decrypted || len(r.Certs) != 2 || r.CertRequest != (tc.auth != tls.NoClientCert) {
				t.Errorf("decrypted %v, %d certificates, certificate request %v", r.Decrypted, len(r.Certs), r.CertRequest)
			}
			// crypto/tls issues tickets for 7 days; after a certificate request only once the Finished checks out
			if r.TicketLifetime != 7*24*3600 {
				t.Errorf("ticket lifetime %d", r.TicketLifetime)
			}
		})
	}
}

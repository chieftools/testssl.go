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
	"encoding/binary"
	"encoding/pem"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chieftools/testssl.go/internal/model"
	"github.com/chieftools/testssl.go/internal/ossl"
	"github.com/chieftools/testssl.go/internal/testcert"
)

// helloParts splits a ClientHello message into its session ID, suites and extensions.
func helloParts(t *testing.T, m []byte) (random, sid []byte, suites []uint16, exts map[uint16][]byte) {
	t.Helper()
	b := m[4:]
	random = b[2:34]
	p := 34
	sid = b[p+1 : p+1+int(b[p])]
	p += 1 + int(b[p])
	n := int(binary.BigEndian.Uint16(b[p:]))
	for i := p + 2; i < p+2+n; i += 2 {
		suites = append(suites, binary.BigEndian.Uint16(b[i:]))
	}
	p += 2 + n
	p += 1 + int(b[p])
	exts = map[uint16][]byte{}
	e := b[p+2:]
	if int(binary.BigEndian.Uint16(b[p:])) != len(e) {
		t.Fatalf("extensions length %d, have %d", binary.BigEndian.Uint16(b[p:]), len(e))
	}
	for len(e) >= 4 {
		typ, l := binary.BigEndian.Uint16(e), int(binary.BigEndian.Uint16(e[2:]))
		exts[typ] = e[4 : 4+l]
		e = e[4+l:]
	}
	if len(e) != 0 {
		t.Fatalf("%d bytes after the extensions", len(e))
	}
	return
}

func TestRenegotiationHello(t *testing.T) {
	vd := bytes.Repeat([]byte{0xab}, 12)
	for _, b := range []*ossl.Build{ossl.Bad102, ossl.OpenSSL35} {
		sc := &Scan{Target: Target{SNI: "example.com"}, OpenSSL: b}
		h := sc.renegoHello()
		h.Build = b
		h.SessionID, h.TicketData = []byte{1, 2, 3}, []byte{4, 5, 6} // as if it had resumed
		ch := h.Record()[5:]
		nch, err := renegotiationHello(ch, vd)
		if err != nil {
			t.Fatal(b.Name, err)
		}
		random, sid, suites, exts := helloParts(t, nch)
		firstRandom, _, firstSuites, firstExts := helloParts(t, ch)
		if bytes.Equal(random, firstRandom) || len(sid) != 0 {
			t.Errorf("%s: random repeated or session ID %x", b.Name, sid)
		}
		if ri := exts[0xff01]; !bytes.Equal(ri, append([]byte{12}, vd...)) {
			t.Errorf("%s: renegotiation_info %x", b.Name, ri)
		}
		if tk, ok := exts[0x0023]; ok && len(tk) != 0 {
			t.Errorf("%s: session ticket %x", b.Name, tk)
		}
		for _, c := range suites {
			if c == 0x00ff {
				t.Errorf("%s: SCSV in a renegotiation", b.Name)
			}
		}
		// both signal with the SCSV in the first hello; OpenSSL sends the extension only when renegotiating
		scsv := false
		for _, c := range firstSuites {
			scsv = scsv || c == 0x00ff
		}
		_, ext := firstExts[0xff01]
		if !scsv || ext || len(suites) != len(firstSuites)-1 {
			t.Errorf("%s: first hello SCSV %v, extension %v; %d suites, then %d", b.Name, scsv, ext, len(firstSuites), len(suites))
		}
		for typ := range firstExts {
			if _, ok := exts[typ]; !ok {
				t.Errorf("%s: extension %#x dropped", b.Name, typ)
			}
		}
	}
}

// The outcomes of the renegotiation lab (docs/lab.md), as testssl.sh -R reported them.
func TestClientRenegoVerdict(t *testing.T) {
	for _, tc := range []struct {
		name     string
		http     bool
		res      renegoResult
		severity string
		finding  string
	}{
		{"allowed", true, renegoResult{true, 11, renegoCompleted}, "HIGH", "VULNERABLE, DoS threat"},
		{"allowed, not HTTP", false, renegoResult{true, 2, renegoCompleted}, "MEDIUM", "VULNERABLE, potential DoS threat"},
		{"refused", true, renegoResult{true, 1, renegoFailed}, "OK", "not vulnerable"},
		{"refused, not HTTP", false, renegoResult{true, 1, renegoFailed}, "OK", "not vulnerable"},
		{"node.js: three allowed", true, renegoResult{true, 4, renegoFailed}, "OK", "not vulnerable, mitigated"},
		{"ignored", true, renegoResult{true, 1, renegoTimedOut}, "OK", "not vulnerable, mitigated"},
		{"ignored, not HTTP", false, renegoResult{true, 1, renegoTimedOut}, "OK", "likely not vulnerable (timed out)"},
		// the second "R" counts as a renegotiation, even when the server closed on it
		{"one allowed, not HTTP", false, renegoResult{true, 2, renegoFailed}, "MEDIUM", "VULNERABLE, potential DoS threat"},
		{"no handshake", true, renegoResult{false, 0, renegoFailed}, "OK", "not vulnerable, mitigated"},
		{"no handshake, not HTTP", false, renegoResult{false, 0, renegoFailed}, "OK", "not vulnerable"},
	} {
		v := clientRenegoVerdict(tc.http, tc.res)
		if v.Severity != tc.severity || v.Finding != tc.finding {
			t.Errorf("%s: %s %q, want %s %q", tc.name, v.Severity, v.Finding, tc.severity, tc.finding)
		}
	}
}

func TestSecureRenegoVerdict(t *testing.T) {
	for _, tc := range []struct {
		r       *Reply
		finding string
	}{
		{&Reply{Alert: 40}, "OpenSSL handshake didn't succeed"},
		{&Reply{Version: 0x0303, extData: map[uint16][]byte{0xff01: {0}}}, "supported"},
		{&Reply{Version: 0x0303}, "VULNERABLE"},
	} {
		if v := secureRenegoVerdict(tc.r); v.Finding != tc.finding {
			t.Errorf("%+v: %q, want %q", tc.r, v.Finding, tc.finding)
		}
	}
}

// crypto/tls refuses a renegotiation with a fatal unexpected_message alert.
func TestRenegoGoServer(t *testing.T) {
	now := time.Now()
	ca := testcert.NewCA(t, pkix.Name{CommonName: "Test CA"}, now)
	key := testcert.ECKey(t)
	der := ca.Issue(t, testcert.Leaf("example.com", now.Add(-time.Hour), now.Add(time.Hour)), key)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MaxVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der, ca.Cert.Raw}, PrivateKey: key}}})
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
				c.SetDeadline(time.Now().Add(5 * time.Second))
				io.Copy(io.Discard, c)
			}()
		}
	}()
	for _, b := range []*ossl.Build{ossl.Bad102, ossl.OpenSSL35} {
		for _, svc := range []string{"HTTP", ""} {
			d := NewDialer()
			sc := &Scan{D: d, Target: Target{Addr: ln.Addr().String(), SNI: "example.com"}, OpenSSL: b}
			s := &model.Server{Service: svc}
			sec, cl, err := sc.renego(context.Background(), s, true)
			if err != nil {
				t.Fatal(err)
			}
			if sec.Finding != "supported" || cl.Finding != "not vulnerable" || d.Conns() != 1 {
				t.Errorf("%s %q: %q, %q in %d connections", b.Name, svc, sec.Finding, cl.Finding, d.Conns())
			}
		}
	}
}

// OpenSSL 3 lets clients renegotiate with -client_renegotiation; skipped without such an openssl.
func TestRenegoOpenSSLServer(t *testing.T) {
	bin, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("no openssl")
	}
	if help, _ := exec.Command(bin, "s_server", "-help").CombinedOutput(); !strings.Contains(string(help), "-client_renegotiation") {
		t.Skip("openssl without -client_renegotiation")
	}
	now := time.Now()
	ca := testcert.NewCA(t, pkix.Name{CommonName: "Test CA"}, now)
	key := testcert.RSAKey(t, 2048)
	der := ca.Issue(t, testcert.Leaf("example.com", now.Add(-time.Hour), now.Add(time.Hour)), key)
	dir := t.TempDir()
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	cmd := exec.Command(bin, "s_server", "-accept", addr, "-cert", certFile, "-key", keyFile, "-quiet",
		"-client_renegotiation", "-rev")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	for i := 0; ; i++ {
		c, err := net.Dial("tcp", addr)
		if err == nil {
			c.Close()
			break
		}
		if i == 50 {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	for _, b := range []*ossl.Build{ossl.Bad102, ossl.OpenSSL35} {
		d := NewDialer()
		sc := &Scan{D: d, Target: Target{Addr: addr, SNI: "example.com"}, OpenSSL: b}
		sec, cl, err := sc.renego(context.Background(), &model.Server{}, true)
		if err != nil {
			t.Fatal(err)
		}
		if sec.Finding != "supported" || cl.Finding != "VULNERABLE, potential DoS threat" || d.Conns() != 1 {
			t.Errorf("%s: %q, %q in %d connections", b.Name, sec.Finding, cl.Finding, d.Conns())
		}
	}
}

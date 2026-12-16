// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"net"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/chieftools/testssl.go/internal/model"
	"github.com/chieftools/testssl.go/internal/ossl"
	"github.com/chieftools/testssl.go/internal/testcert"
)

// protocolsScan runs Ciphers, then Protocols, against addr and returns the connections Protocols made.
func protocolsScan(t *testing.T, addr string, b *ossl.Build) (*model.Server, int) {
	t.Helper()
	d := NewDialer()
	d.Timeout = 5 * time.Second
	sc := &Scan{D: d, Target: Target{Addr: addr, SNI: "example.com"}, OpenSSL: b}
	s := &model.Server{}
	if err := sc.Ciphers(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	before := d.Conns()
	if err := sc.Protocols(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	return s, d.Conns() - before
}

func TestProtocolsGoServer(t *testing.T) {
	addr := goServer(t, &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"spdy/3.1", "http/1.1", "h2"}})
	for _, b := range []*ossl.Build{ossl.Bad102, ossl.OpenSSL35} {
		s, conns := protocolsScan(t, addr, b)
		if s.SizeLimitBug || len(s.DowngradedTo) != 0 || !slices.Equal(s.TLS13Versions, []uint16{0x0304}) || s.NPN != "" {
			t.Errorf("%s: size limit bug %v, downgrades %v, TLS 1.3 %x, NPN %q", b.Name, s.SizeLimitBug, s.DowngradedTo,
				s.TLS13Versions, s.NPN)
		}
		// the ALPN protocols in ALPN_PROTOs' order; with 1.0.2's TLS 1.2 hello from the ServerHello, with
		// 3.5.9's TLS 1.3 hello from the encrypted extensions
		if want := []string{"h2", "spdy/3.1", "http/1.1"}; !slices.Equal(s.ALPN, want) {
			t.Errorf("%s: ALPN %q, want %q", b.Name, s.ALPN, want)
		}
		// pretest, SSLv3, TLS 1, TLS 1.1, two draft hellos, ALPN: three protocols and the one that finds none
		if conns != 10 {
			t.Errorf("%s: %d connections, want 10", b.Name, conns)
		}
	}
}

func TestProtocolsDowngrade(t *testing.T) {
	// TLS 1.2 only: the TLS 1.3 hello gets a TLS 1.2 ServerHello; run_protocols' hellos for TLS 1 and 1.1
	// fail, as crypto/tls doesn't answer them with TLS 1.2
	addr := goServer(t, &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12})
	s, _ := protocolsScan(t, addr, ossl.Bad102)
	if want := map[model.Protocol]uint16{model.TLS13: 0x0303}; len(s.DowngradedTo) != 1 || s.DowngradedTo[model.TLS13] != 0x0303 {
		t.Errorf("downgrades %v, want %v", s.DowngradedTo, want)
	}
	if s.TLS13Versions != nil || len(s.ALPN) != 0 {
		t.Errorf("TLS 1.3 %x, ALPN %q", s.TLS13Versions, s.ALPN)
	}
}

// limitProxy forwards connections to addr but closes those whose ClientHello has more than 128 suites, as
// servers with the 128 cipher limit bug do; closed counts them.
func limitProxy(t *testing.T, addr string) (proxy string, closed *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	closed = new(atomic.Int32)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				hdr := make([]byte, 5)
				if _, err := io.ReadFull(c, hdr); err != nil || hdr[0] != 0x16 {
					return
				}
				body := make([]byte, binary.BigEndian.Uint16(hdr[3:]))
				if _, err := io.ReadFull(c, body); err != nil {
					return
				}
				p := 4 + 2 + 32
				p += 1 + int(body[p])
				if binary.BigEndian.Uint16(body[p:])/2 > 128 {
					closed.Add(1)
					return
				}
				u, err := net.Dial("tcp", addr)
				if err != nil {
					return
				}
				defer u.Close()
				u.Write(append(hdr, body...))
				go func() { io.Copy(u, c); u.Close() }()
				io.Copy(c, u)
			}()
		}
	}()
	return ln.Addr().String(), closed
}

func TestProtocolsSizeLimit(t *testing.T) {
	addr := goServer(t, &tls.Config{MinVersion: tls.VersionTLS12})
	for _, b := range []*ossl.Build{ossl.Bad102, ossl.OpenSSL35} {
		direct := &model.Server{}
		if err := (&Scan{D: NewDialer(), Target: Target{Addr: addr, SNI: "example.com"}, OpenSSL: b}).Ciphers(
			context.Background(), direct); err != nil {
			t.Fatal(err)
		}
		// behind the proxy the first TLS 1.2 hello with more than 128 suites goes unanswered, so does the
		// pretest, and the suites go in bundles: the same suites, and nothing else closed
		proxy, closed := limitProxy(t, addr)
		s, _ := protocolsScan(t, proxy, b)
		if !s.SizeLimitBug || !s.Offers(model.TLS12) {
			t.Errorf("%s: size limit bug %v, protocols %v", b.Name, s.SizeLimitBug, s.Protocols)
		}
		if !slices.Equal(s.Ciphers, direct.Ciphers) {
			t.Errorf("%s: suites behind the proxy\n%v\nwant\n%v", b.Name, s.Ciphers, direct.Ciphers)
		}
		if n := closed.Load(); n != 2 {
			t.Errorf("%s: %d hellos closed, want 2 (the first long one and the pretest)", b.Name, n)
		}
	}
	if n := len(sizeLimitOverflow) + len(tls12Ciphers); n != 129 {
		t.Errorf("pretest offers %d suites, want 129", n)
	}
}

func TestBundles(t *testing.T) {
	for _, tc := range []struct {
		n    int
		want []int
	}{{0, []int{0}}, {128, []int{128}}, {129, []int{65, 64}}, {170, []int{85, 85}}, {346, []int{116, 116, 114}}} {
		var got []int
		for _, b := range bundles(make([]uint16, tc.n)) {
			got = append(got, len(b))
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%d suites: bundles of %v, want %v", tc.n, got, tc.want)
		}
	}
}

func TestTLS12Offered(t *testing.T) {
	tlsDataLists()
	oc := func(code string) model.OfferedCipher { return model.OfferedCipher{Protocol: model.TLS12, Code: code} }
	s := &model.Server{Protocols: map[model.Protocol]model.Offer{model.TLS12: model.Offered},
		Ciphers: []model.OfferedCipher{oc("9c"), oc("c02f"), oc("c030")}, Order: map[model.Protocol]model.CipherOrder{}}
	// the client's order: TLS12_CIPHER has c030 before c02f before 009c
	s.Order[model.TLS12] = model.OrderClient
	first := tls12Offered(s)
	if i, j := slices.Index(tls12Ciphers, first), slices.Index(tls12Ciphers, 0x009c); first == 0 || i > j {
		t.Errorf("client order: %04x", first)
	}
	s.Order[model.TLS12] = model.OrderServer
	if c := tls12Offered(s); c != 0x009c {
		t.Errorf("server order: %04x, want 009c", c)
	}
}

func TestDraftHello(t *testing.T) {
	tlsDataLists()
	sv := extension(0x002b, []byte{4, 0x7f, 0x16, 0x7f, 0x15})
	rec := Hello{Version: VersionTLS13, Ciphers: tls13Ciphers, KeyShareExt: 0x0028, Extra: sv}.Record()
	h := parseHello(t, rec)
	if findExtension(h.exts, 0x0028) == nil {
		t.Errorf("no key shares in extension 40")
	}
	if findExtension(h.exts, 0x0033) != nil {
		t.Errorf("key shares in extension 51 too")
	}
	if got := findExtension(h.exts, 0x002b); string(got) != string(sv[4:]) {
		t.Errorf("supported_versions % x", got)
	}
	// a ServerHello of draft 28 names it in supported_versions, one of draft 18 in its version
	for _, c := range []struct {
		version uint16
		exts    []byte
		draft   uint16
	}{
		{0x0303, extension(0x002b, []byte{0x7f, 0x1c}), 0x7f1c},
		{0x7f12, nil, 0x7f12},
		{0x0303, extension(0x002b, []byte{0x03, 0x04}), 0},
	} {
		m := binary.BigEndian.AppendUint16(nil, c.version)
		m = append(m, make([]byte, 32)...)
		m = append(m, 0, 0x13, 0x01, 0)
		m = binary.BigEndian.AppendUint16(m, uint16(len(c.exts)))
		m = append(m, c.exts...)
		r := &Reply{}
		if err := r.serverHello(m); err != nil {
			t.Fatal(err)
		}
		if r.Version != 0x0304 || r.Draft != c.draft {
			t.Errorf("%04x %x: version %04x draft %04x, want 0304 %04x", c.version, c.exts, r.Version, r.Draft, c.draft)
		}
	}
}

// quicServer runs a quic-go server with the ALPN protocols on localhost and returns its address.
func quicServer(t *testing.T, alpn ...string) string {
	t.Helper()
	now := time.Now()
	ca := testcert.NewCA(t, pkix.Name{CommonName: "Test CA"}, now)
	key := testcert.ECKey(t)
	der := ca.Issue(t, testcert.Leaf("example.com", now.Add(-time.Hour), now.Add(time.Hour)), key)
	conf := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, NextProtos: alpn}
	ln, err := quic.ListenAddr("127.0.0.1:0", conf, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go func() { <-c.Context().Done() }()
		}
	}()
	return ln.Addr().String()
}

func TestQUIC(t *testing.T) {
	closed, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := closed.LocalAddr().String()
	closed.Close()
	for _, c := range []struct {
		name, addr string
		want       model.QUICResult
	}{
		{"h3", quicServer(t, "h3"), model.QUICOffered},
		{"other ALPN", quicServer(t, "h3-29"), model.QUICFailed}, // the server closes: "UDP connection succeeded"
		{"closed port", closedAddr, model.QUICTimeout},           // s_client carries on after the ICMP error
	} {
		d := NewDialer()
		sc := &Scan{D: d, Target: Target{Addr: c.addr, SNI: "example.com"}}
		s := &model.Server{Service: "HTTP"}
		start := time.Now()
		if err := sc.QUIC(context.Background(), s); err != nil {
			t.Fatal(err)
		}
		if s.QUIC != c.want {
			t.Errorf("%s: %v, want %v", c.name, s.QUIC, c.want)
		}
		if took := time.Since(start); (c.want == model.QUICTimeout) != (took >= quicWait) || took > quicWait+time.Second {
			t.Errorf("%s: took %v", c.name, took)
		}
	}
	// not HTTP: no QUIC check
	sc := &Scan{D: NewDialer(), Target: Target{Addr: closedAddr}}
	s := &model.Server{Service: "SMTP"}
	if sc.QUIC(context.Background(), s); s.QUIC != model.QUICUnknown || sc.D.Conns() != 0 {
		t.Errorf("SMTP: %v, %d connections", s.QUIC, sc.D.Conns())
	}
}

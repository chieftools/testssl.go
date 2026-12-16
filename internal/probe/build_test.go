// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package probe

import (
	"bytes"
	"compress/zlib"
	"slices"
	"testing"

	"github.com/chieftools/testssl.go/internal/ossl"
)

// The TLS 1.3 groups of prepare_tls_clienthello for a reply that is decrypted: "all+" offers only what
// testssl.sh's OpenSSL can derive a key with, "all" puts X25519 and X448 last when it can't.
func TestGroupsByBuild(t *testing.T) {
	for _, tc := range []struct {
		name string
		got  []uint16
		want []uint16
	}{
		{"all+ 1.0.2", groupsTLS13AllPlus(ossl.Bad102), []uint16{0x17, 0x18, 0x19, 0x1f, 0x20, 0x21, 0x100, 0x101}},
		{"all+ 3.5.9", groupsTLS13AllPlus(ossl.OpenSSL35), []uint16{0x1d, 0x17, 0x1e, 0x18, 0x19, 0x1f, 0x20, 0x21,
			0x100, 0x101, 0x11ea, 0x11ec, 0x11ef, 0x200, 0x201, 0x202, 0x11e9, 0x11eb, 0x11ed}},
		{"all 1.0.2", groupsTLS13All(ossl.Bad102), []uint16{0x17, 0x18, 0x19, 0x1f, 0x20, 0x21, 0x100, 0x101,
			0x1d, 0x1e, 0x200, 0x201, 0x202, 0x11e9, 0x11ea, 0x11eb, 0x11ec, 0x11ed, 0x6399, 0x29, 0x11ee, 0x11ef}},
		{"all 3.5.9", groupsTLS13All(ossl.OpenSSL35), []uint16{0x1d, 0x17, 0x1e, 0x18, 0x19, 0x1f, 0x20, 0x21, 0x100,
			0x101, 0x200, 0x201, 0x202, 0x11e9, 0x11ea, 0x11eb, 0x11ec, 0x11ed, 0x6399, 0x29, 0x11ee, 0x11ef}},
	} {
		if !slices.Equal(tc.got, tc.want) {
			t.Errorf("%s: %x", tc.name, tc.got)
		}
	}
	// "all": no key share for X25519 unless it comes first, when the OpenSSL can't use it
	h := Hello{Version: VersionTLS13, Ciphers: tls13CipherList, Mode: "all", Build: ossl.Bad102}
	if ks := findExtension(parseHello(t, h.Record()).exts, 0x0033); ks == nil || bytes.Contains(ks, []byte{0x00, 0x1d, 0x00, 0x20}) {
		t.Errorf("key shares %x", ks)
	}
}

// run_tls_fallback_scsv's verdict when neither a certificate nor one of the two alerts came: 1.0.2's
// s_client prints "ssl handshake failure" for any failed handshake, 3.x doesn't.
func TestFallbackVerdictByBuild(t *testing.T) {
	r := &Reply{Alert: 70}
	if v := fallbackVerdict(r, ossl.Bad102); v.Severity != "MEDIUM" {
		t.Errorf("1.0.2: %+v", v)
	}
	if v := fallbackVerdict(r, ossl.OpenSSL35); v.Severity != "WARN" {
		t.Errorf("3.5.9: %+v", v)
	}
	if v := fallbackVerdict(&Reply{Alert: 86}, ossl.Bad102); v.Finding != "supported" {
		t.Errorf("inappropriate_fallback: %+v", v)
	}
}

// A zlib CompressedCertificate (RFC 8879) is inflated to the Certificate message, as `openssl zlib -d` does.
func TestInflateCertificate(t *testing.T) {
	cert := append([]byte{0, 0, 0, 0, 0, 5}, "hello"...)
	var z bytes.Buffer
	w := zlib.NewWriter(&z)
	w.Write(cert)
	w.Close()
	n := len(cert)
	msg := append([]byte{0, 1, byte(n >> 16), byte(n >> 8), byte(n), byte(z.Len() >> 16), byte(z.Len() >> 8), byte(z.Len())}, z.Bytes()...)
	got, err := inflateCertificate(msg)
	if err != nil || !bytes.Equal(got, cert) {
		t.Errorf("%x %v", got, err)
	}
	msg[4]++ // a wrong length is an error, as in parse_tls_serverhello
	if _, err := inflateCertificate(msg); err == nil {
		t.Error("length not checked")
	}
}

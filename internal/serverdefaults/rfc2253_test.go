// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package serverdefaults

import (
	"encoding/hex"
	"testing"
)

// TestRFC2253 checks the names against `openssl x509 -issuer -nameopt RFC2253,-esc_msb` (OpenSSL 3.5), which is
// how print_dn shows the CA names of a CertificateRequest.
func TestRFC2253(t *testing.T) {
	for _, tc := range []struct{ der, want string }{
		{"302e310b3009060355040613024e4c310c300a060355040a13034c61623111300f060355040313084c616220526f6f74", `CN=Lab Root,O=Lab,C=NL`},
		{"303e31133011060355040a130a546573742c20496e632e31163008060355040b130163300a060355040b1303612b62310f300d06035504030c0620236c656164", `CN=\ #lead,OU=a\+b+OU=c,O=Test\, Inc.`},
		{"305d31133011060a0992268993f22c6401191303636f6d31173015060a0992268993f22c64011913076578616d706c65311c301a06092a864886f70d0109010c0d78406578616d706c652e636f6d310f300d06035504031306747261696c20", `CN=trail\ ,emailAddress=x@example.com,DC=example,DC=com`},
		{"30303117301506035504030c0e5a6fc3ab20227122203c783e3b5c3115301306092b06010401868d1f0113066f7061717565", `1.3.6.1.4.1.99999.1=#13066F7061717565,CN=Zoë \"q\" \<x\>\;\\`},
	} {
		raw, _ := hex.DecodeString(tc.der)
		if got := RFC2253(raw); got != tc.want {
			t.Errorf("got  %s\nwant %s", got, tc.want)
		}
	}
}

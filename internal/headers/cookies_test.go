// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package headers

import "testing"

// TestCookieAttributes checks reSecure and reHttpOnly against run_cookie_flags' grep -aciE, as the
// testssl.sh image's BusyBox grep counted these lines.
func TestCookieAttributes(t *testing.T) {
	for _, tc := range []struct {
		line             string
		secure, httpOnly bool
	}{
		{"Set-Cookie: a=1; Secure\r", true, false},
		{"Set-Cookie: a=1; Secure; HttpOnly\r", true, true},
		{"Set-Cookie: secure=1; path=/\r", false, false},
		{"Set-Cookie: insecure_name=3; path=/\r", false, false},
		{"Set-Cookie: a=1;Secure=yes;HttpOnly=1\r", true, true},
		{"Set-Cookie: a=1; Secure ; HttpOnly \r", true, true},
		{"Set-Cookie: a=1; SECURE\r", true, false},
		{"Set-Cookie: a=1; path=/secure\r", false, false},
		{"Set-Cookie: a=1; SecureX\r", false, false},
		{"Set-Cookie: a=1; \thttponly\t\r", false, true},
		{"Set-Cookie: a=1; Secure=; HttpOnly=a=b\r", true, true},
		{"Set-Cookie: a=1; httponlyx; secure\r", true, false},
		{"Set-Cookie: a=1; HttpOnly", false, true},
		{"Set-Cookie: a=1; secure ", true, false},
		{"Set-Cookie: a=1; Secure\r\r", false, false},
		{"Set-Cookie: b=1; Secure\rx; HttpOnly\r", false, true},
	} {
		if got := reSecure.MatchString(tc.line); got != tc.secure {
			t.Errorf("%q: secure %v, want %v", tc.line, got, tc.secure)
		}
		if got := reHttpOnly.MatchString(tc.line); got != tc.httpOnly {
			t.Errorf("%q: HttpOnly %v, want %v", tc.line, got, tc.httpOnly)
		}
	}
}

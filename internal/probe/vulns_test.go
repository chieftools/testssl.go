// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package probe

import (
	"os"
	"strings"
	"testing"
)

// The "test failed, around line" findings give testssl.sh's $LINENO: they move with upstream/testssl.sh.
func TestCCSLines(t *testing.T) {
	b, err := os.ReadFile("../../upstream/testssl.sh")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(b), "\n")
	for _, tc := range []struct {
		line int
		want string
	}{
		{ccsProtocolLine, `fileout "$jsonID" "DEBUG" "test failed, around line $LINENO, debug info (${tls_hello_ascii:0:14})"`},
		{ccsOtherLine, `fileout "$jsonID" "DEBUG" "test failed, around line $LINENO, debug info (${tls_hello_ascii:0:12},$byte6)"`},
	} {
		if tc.line > len(lines) || !strings.Contains(lines[tc.line-1], tc.want) {
			t.Errorf("line %d of upstream/testssl.sh isn't run_ccs_injection's %s", tc.line, tc.want)
		}
	}
}

func TestCCSVerdictLines(t *testing.T) {
	for _, tc := range []struct {
		reply []byte
		want  string
	}{
		// an alert without a TLS version
		{[]byte{0x15, 0x03, 0x05, 0x00, 0x02, 0x02, 0x0a}, "test failed, around line 18089, debug info (1503050002020A)"},
		// neither empty, an alert nor a short read
		{[]byte{0x16, 0x03, 0x03, 0x00, 0x02, 0x02, 0x0a}, "test failed, around line 18130, debug info (160303000202,0A)"},
	} {
		if got := ccsVerdict(tc.reply, false); got.Finding != tc.want {
			t.Errorf("%X: %q, want %q", tc.reply, got.Finding, tc.want)
		}
	}
}

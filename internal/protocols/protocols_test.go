// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package protocols

import (
	"strings"
	"testing"

	"go.chief.tools/testssl.go/internal/model"
)

// run_alpn: h2 has its own finding, the other protocols are joined by ", ".
func TestALPN(t *testing.T) {
	for _, tc := range []struct {
		alpn []string
		want string
	}{
		{nil, "ALPN INFO not offered"},
		{[]string{"h2"}, "ALPN_HTTP2 OK h2"},
		{[]string{"http/1.1"}, "ALPN INFO http/1.1"},
		{[]string{"h2", "spdy/3.1", "http/1.1"}, "ALPN_HTTP2 OK h2|ALPN INFO spdy/3.1, http/1.1"},
	} {
		s := &model.Server{Protocols: map[model.Protocol]model.Offer{model.TLS12: model.Offered}, ALPN: tc.alpn}
		var got []string
		for _, f := range Findings(s) {
			if strings.HasPrefix(f.ID, "ALPN") {
				got = append(got, f.ID+" "+f.Severity+" "+f.Finding)
			}
		}
		if g := strings.Join(got, "|"); g != tc.want {
			t.Errorf("%q: %s, want %s", tc.alpn, g, tc.want)
		}
	}
}

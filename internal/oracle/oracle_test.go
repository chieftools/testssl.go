// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package oracle

import (
	"slices"
	"testing"

	"go.chief.tools/testssl.go/internal/model"
	"go.chief.tools/testssl.go/internal/report"
)

// The ALPN finding runs the protocols together in reports of testssl.sh before bf98fb1e, and joins them by ", "
// since.
func TestReadALPN(t *testing.T) {
	for _, finding := range []string{"spdy/3.1http/1.1", "spdy/3.1, http/1.1"} {
		sr := &report.ScanResult{Sections: map[string][]report.Finding{"protocols": {
			{ID: "ALPN_HTTP2", Severity: "OK", Finding: "h2"},
			{ID: "ALPN", Severity: "INFO", Finding: finding},
		}}}
		s := &model.Server{}
		readProtocolAnswers(s, sr)
		if want := []string{"h2", "spdy/3.1", "http/1.1"}; !slices.Equal(s.ALPN, want) {
			t.Errorf("%q: %q, want %q", finding, s.ALPN, want)
		}
	}
}

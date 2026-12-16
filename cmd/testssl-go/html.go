// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package main

import (
	"io"
	"runtime/debug"

	"github.com/chieftools/testssl.go/internal/htmlreport"
	"github.com/chieftools/testssl.go/internal/ossl"
	"github.com/chieftools/testssl.go/internal/report"
)

// writeHTML writes the page testssl.sh's --htmlfile would, rendered from the JSON report just written, so the
// page shows exactly what the report says. The banner names testssl.go and the testssl.sh version it is based on.
func writeHTML(w io.Writer, jsonReport []byte, build *ossl.Build) error {
	r, err := report.Decode(jsonReport)
	if err != nil {
		return err
	}
	return htmlreport.Render(w, r, htmlreport.Options{Version: version(), Ciphers: build.NrCiphers})
}

// version is testssl.go's version: the module version of an installed release, otherwise the VCS revision the
// binary was built from.
func version() string {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return "dev"
	}
	if v := bi.Main.Version; v != "" && v != "(devel)" {
		return v
	}
	rev, dirty := "", false
	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			dirty = s.Value == "true"
		}
	}
	if len(rev) > 12 {
		rev = rev[:12]
	}
	switch {
	case rev == "":
		return "dev"
	case dirty:
		return rev + "-dirty"
	}
	return rev
}

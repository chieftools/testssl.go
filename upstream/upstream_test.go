// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package upstream

import (
	"os"
	"regexp"
	"testing"
)

// TestVersion: Version is the VERSION of the testssl.sh copy next to the data files.
func TestVersion(t *testing.T) {
	b, err := os.ReadFile("testssl.sh")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^declare -r VERSION="([^"]+)"`).FindSubmatch(b)
	if m == nil || string(m[1]) != Version {
		t.Errorf("testssl.sh VERSION %q, Version %q", m, Version)
	}
	if len(Commit()) != 40 {
		t.Errorf("Commit() = %q", Commit())
	}
}

func TestReportVersion(t *testing.T) {
	v := ReportVersion("v0.1.0")
	if want := "3.3dev " + Commit()[:7] + " testssl.go v0.1.0"; v != want {
		t.Errorf("ReportVersion = %q, want %q", v, want)
	}
}

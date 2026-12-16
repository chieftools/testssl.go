// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package cipherlists_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chieftools/testssl.go/internal/cipherlists"
	"github.com/chieftools/testssl.go/internal/oracle"
	"github.com/chieftools/testssl.go/internal/report"
)

// TestCorpus derives the cipher categories of every report in $TESTSSL_CORPUS and compares them with
// testssl.sh's, see docs/corpus.md.
func TestCorpus(t *testing.T) {
	dir := os.Getenv("TESTSSL_CORPUS")
	if dir == "" {
		t.Skip("TESTSSL_CORPUS not set")
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	var total, ok int
	for _, file := range files {
		rep, err := report.ReadFile(file)
		if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		if !strings.HasPrefix(rep.Version, "3.3") {
			continue
		}
		for i := range rep.Results {
			sr := &rep.Results[i]
			want := sr.Sections["ciphers"]
			if len(want) == 0 {
				continue
			}
			total++
			if equal(cipherlists.Findings(oracle.FromScanResult(sr)), want) {
				ok++
			} else if testing.Verbose() {
				t.Logf("%s %s differs", filepath.Base(file), sr.IP)
			}
		}
	}
	if total == 0 {
		t.Fatal("no 3.3dev reports found")
	}
	share := float64(ok) / float64(total)
	t.Logf("%d of %d cipher category sections identical (%.2f%%)", ok, total, 100*share)
	if share < 0.998 {
		t.Errorf("only %.2f%% of cipher category sections identical", 100*share)
	}
}

func equal(a, b []report.Finding) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

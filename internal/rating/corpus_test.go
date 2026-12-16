// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package rating_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chieftools/testssl.go/internal/oracle"
	"github.com/chieftools/testssl.go/internal/rating"
	"github.com/chieftools/testssl.go/internal/report"
)

// TestCorpus rates every report in $TESTSSL_CORPUS and requires the result of testssl.sh, see docs/corpus.md.
// A few reports can't match: testssl.sh's internal protocol state changed by a failed probe that leaves no
// trace in the report. TESTSSL_CORPUS_MIN sets the share that has to match, 0.998 by default.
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
			if len(sr.Sections["rating"]) == 0 {
				continue
			}
			total++
			got := rating.Rate(oracle.FromScanResult(sr))
			if equal(got, sr.Sections["rating"]) {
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
	t.Logf("%d of %d ratings identical (%.2f%%)", ok, total, 100*share)
	if share < 0.998 {
		t.Errorf("only %.2f%% of ratings identical", 100*share)
	}
}

func equal(a, b []report.Finding) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].ID != b[i].ID || a[i].Severity != b[i].Severity || a[i].Finding != b[i].Finding {
			return false
		}
	}
	return true
}

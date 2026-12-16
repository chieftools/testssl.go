// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package fs_test

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/chieftools/testssl.go/internal/fs"
	"github.com/chieftools/testssl.go/internal/oracle"
	"github.com/chieftools/testssl.go/internal/report"
)

// upstream commit e86b7844 (2026-12-03) made run_fs report KEMs and curves also when there are none. Cert
// Chief's reports have the new behaviour from this time on; older reports aren't compared.
var since = time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC).Unix()

// TestCorpus derives the forward secrecy section of every recent report in $TESTSSL_CORPUS and compares it
// with testssl.sh's, see docs/corpus.md. A few reports contradict themselves (flaky TLS 1.3 detection, load
// balancers whose backends differ), hence the threshold.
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
		start, _ := strconv.ParseInt(rep.StartTime, 10, 64)
		if !strings.HasPrefix(rep.Version, "3.3") || start < since {
			continue
		}
		for i := range rep.Results {
			sr := &rep.Results[i]
			want := sr.Sections["fs"]
			if len(want) == 0 {
				continue
			}
			total++
			if equal(fs.Findings(oracle.FromScanResult(sr)), want) {
				ok++
			} else if testing.Verbose() {
				t.Logf("%s %s differs", filepath.Base(file), sr.IP)
			}
		}
	}
	if total == 0 {
		t.Skip("no 3.3dev reports since 2026-12-04")
	}
	share := float64(ok) / float64(total)
	t.Logf("%d of %d forward secrecy sections identical (%.2f%%)", ok, total, 100*share)
	if share < 0.99 {
		t.Errorf("only %.2f%% of forward secrecy sections identical", 100*share)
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

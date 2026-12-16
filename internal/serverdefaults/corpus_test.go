// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package serverdefaults_test

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/chieftools/testssl.go/internal/oracle"
	"github.com/chieftools/testssl.go/internal/report"
	"github.com/chieftools/testssl.go/internal/serverdefaults"
)

// Reports from before 2026-12-04 were made by older 3.3dev commits that lack TLS_misses_extension_23 or
// still looked up CAA records, see docs/corpus.md; they aren't compared.
var since = time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC).Unix()

// certChief are the options Cert Chief runs testssl.sh with.
var certChief = serverdefaults.Options{DaysWarn1: 14, DaysWarn2: 7, DaysValidShortLived: 10}

// TestCorpus derives the server defaults section of every recent report in $TESTSSL_CORPUS and compares it
// with testssl.sh's. A few reports contradict themselves (flaky TLS 1.3 detection), hence the threshold.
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
			oracle.Upgrade(sr)
			want := sr.Sections["serverDefaults"]
			if len(want) == 0 {
				continue
			}
			total++
			if equal(serverdefaults.Findings(oracle.FromScanResult(sr), certChief), want) {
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
	t.Logf("%d of %d server defaults sections identical (%.2f%%)", ok, total, 100*share)
	if share < 0.99 {
		t.Errorf("only %.2f%% of server defaults sections identical", 100*share)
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

// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package protocols_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chieftools/testssl.go/internal/oracle"
	"github.com/chieftools/testssl.go/internal/protocols"
	"github.com/chieftools/testssl.go/internal/report"
)

// TestCorpus derives the protocols and pretest sections of every 3.3dev report in $TESTSSL_CORPUS and
// compares them with testssl.sh's, see docs/corpus.md.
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
			want := append(append([]report.Finding{}, sr.Sections["pretest"]...), sr.Sections["protocols"]...)
			if len(sr.Sections["protocols"]) == 0 {
				continue
			}
			total++
			s := oracle.FromScanResult(sr)
			got := append(protocols.Pretest(s), protocols.Findings(s)...)
			if d := diff(got, want); d == "" {
				ok++
			} else if testing.Verbose() {
				t.Logf("%s %s: %s", filepath.Base(file), sr.IP, d)
			}
		}
	}
	if total == 0 {
		t.Skip("no 3.3dev reports")
	}
	share := float64(ok) / float64(total)
	t.Logf("%d of %d protocols sections identical (%.2f%%)", ok, total, 100*share)
	if share < 0.99 {
		t.Errorf("only %.2f%% of protocols sections identical", 100*share)
	}
}

func diff(got, want []report.Finding) string {
	line := func(f report.Finding) string {
		return fmt.Sprintf("%s %s %q %s %s", f.ID, f.Severity, f.Finding, f.CVE, f.CWE)
	}
	for i := 0; i < len(got) || i < len(want); i++ {
		var g, w string
		if i < len(got) {
			g = line(got[i])
		}
		if i < len(want) {
			w = line(want[i])
		}
		if g != w {
			return fmt.Sprintf("got %s, want %s", g, w)
		}
	}
	return ""
}

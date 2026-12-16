// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package clientsim_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chieftools/testssl.go/internal/clientsim"
	"github.com/chieftools/testssl.go/internal/oracle"
	"github.com/chieftools/testssl.go/internal/report"
)

// TestCorpus replays the clients of every 3.3dev report in $TESTSSL_CORPUS with testssl.sh's answers
// standing in for the server: Simulate has to work out every client's answer from those it asks for, and
// the browserSimulations section has to come out as testssl.sh wrote it. See docs/corpus.md.
func TestCorpus(t *testing.T) {
	dir := os.Getenv("TESTSSL_CORPUS")
	if dir == "" {
		t.Skip("TESTSSL_CORPUS not set")
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	var total, ok, replays int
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
			want := sr.Sections["browserSimulations"]
			s := oracle.FromScanResult(sr)
			truth := s.ClientSims
			clients := clientsim.Clients(s.Service)
			if len(want) == 0 || len(truth) != len(want) || len(clients) != len(want) {
				continue // older 3.3dev commits: no key exchange in the findings, or another client list
			}
			total++
			answers, n, err := clientsim.Simulate(clients, s, func(c clientsim.Client) (clientsim.Answer, error) {
				return truth[c.Short], nil
			})
			if err != nil {
				t.Fatal(err)
			}
			replays += n
			s.ClientSims = answers
			if d := diff(clientsim.Findings(s), want); d == "" {
				ok++
			} else if testing.Verbose() {
				t.Logf("%s %s: %s", filepath.Base(file), sr.IP, d)
			}
		}
	}
	if total == 0 {
		t.Skip("no 3.3dev reports with key exchanges")
	}
	share := float64(ok) / float64(total)
	t.Logf("%d of %d browserSimulations sections identical (%.2f%%), %.2f handshakes each", ok, total, 100*share,
		float64(replays)/float64(total))
	if share < 0.99 {
		t.Errorf("only %.2f%% of browserSimulations sections identical", 100*share)
	}
}

func diff(got, want []report.Finding) string {
	if len(got) != len(want) {
		return fmt.Sprintf("%d findings, want %d", len(got), len(want))
	}
	for i := range got {
		if got[i] != want[i] {
			return fmt.Sprintf("%s %q, want %s %q", got[i].ID, got[i].Finding, want[i].ID, want[i].Finding)
		}
	}
	return ""
}

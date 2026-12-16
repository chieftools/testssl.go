// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chieftools/testssl.go/internal/report"
)

func scanReport(serverDefaults, headers []report.Finding) *report.Report {
	return &report.Report{Results: []report.ScanResult{{TargetHost: "example.com", IP: "192.0.2.1", Port: "443",
		Sections: map[string][]report.Finding{"serverDefaults": serverDefaults, "headerResponse": headers}}}}
}

func TestCompare(t *testing.T) {
	want := scanReport(
		[]report.Finding{{ID: "TLS_session_ticket", Severity: "INFO", Finding: "valid for 7200 seconds only (<daily)"}},
		[]report.Finding{{ID: "HTTP_headerTime", Severity: "INFO", Finding: "1765800000"}, {ID: "HSTS", Severity: "OK", Finding: "730 days"}})
	got := scanReport(
		[]report.Finding{{ID: "TLS_session_ticket", Severity: "INFO", Finding: "valid for 7200 seconds only (<daily)"}},
		[]report.Finding{{ID: "HTTP_headerTime", Severity: "INFO", Finding: "1765800042"}})
	diffs := compare(want, got, map[string]bool{"HTTP_headerTime": true})
	if len(diffs) != 1 || diffs[0].key() != "headerResponse HSTS" || !strings.HasPrefix(diffs[0].String(), "headerResponse: missing HSTS OK") {
		t.Fatalf("diffs %q", diffs)
	}
	got.Results[0].Sections["headerResponse"][0].Severity = "WARN"
	if diffs := compare(want, got, map[string]bool{"HTTP_headerTime": true}); len(diffs) != 2 {
		t.Fatalf("a volatile finding of another severity: diffs %q", diffs)
	}
}

// The testssl.sh report of a pair is upgraded to the current texts: an image of 8ec2dc2 still says "master
// secret".
func TestComparePairs(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, r *report.Report) {
		f, err := os.Create(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := report.Write(f, r); err != nil {
			t.Fatal(err)
		}
	}
	ext := func(text string) []report.Finding {
		return []report.Finding{{ID: "TLS_extensions", Severity: "INFO", Finding: text}}
	}
	write("a.sh.json", scanReport(ext("'renegotiation info/#65281' 'extended master secret/#23'"), nil))
	write("a.go.json", scanReport(ext("'renegotiation info/#65281' 'extended main secret/#23'"), nil))
	write("b.sh.json", scanReport(ext("'renegotiation info/#65281'"), nil))
	write("b.go.json", scanReport(ext("'renegotiation info/#65281' 'session ticket/#35'"), nil))
	write("c.sh.json", scanReport(nil, nil)) // no testssl-go report: not a pair

	stdout := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w
	differ := comparePairs(dir, map[string]bool{}, 3)
	w.Close()
	os.Stdout = stdout
	b, _ := io.ReadAll(r)
	out := string(b)
	if !differ || !strings.HasPrefix(out, "1 of 2 pairs identical (50.00%)\n  serverDefaults TLS_extensions") || !strings.Contains(out, "b serverDefaults:") {
		t.Fatalf("output %q", out)
	}
}

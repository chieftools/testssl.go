// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package htmlreport

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/chieftools/testssl.go/internal/report"
)

var (
	showDiff = flag.Int("htmldiff", 0, "show the N most frequent differing lines")
	section  = flag.String("htmlsection", "", "count differences only in this section (its headline)")
	outDir   = flag.String("htmlout", "", "write the rendered pages into this directory")
)

// TestCorpus renders testssl.sh's own reports in $TESTSSL_HTML_PAGES (directories separated by colons; each
// X.html with its X.json next to it or in $TESTSSL_CORPUS) and compares the pages with the HTML testssl.sh
// wrote for the same scans: the share of testssl.sh's lines that the rendered page has too.
func TestCorpus(t *testing.T) {
	dirs := os.Getenv("TESTSSL_HTML_PAGES")
	if dirs == "" {
		t.Skip("TESTSSL_HTML_PAGES not set")
	}
	var pages, want, have int
	missing, extra := map[string]int{}, map[string]int{}
	for _, dir := range strings.Split(dirs, ":") {
		files, _ := filepath.Glob(filepath.Join(dir, "*.html"))
		for _, file := range files {
			jsonFile := strings.TrimSuffix(file, ".html") + ".json"
			if _, err := os.Stat(jsonFile); err != nil {
				jsonFile = filepath.Join(os.Getenv("TESTSSL_CORPUS"), filepath.Base(jsonFile))
			}
			r, err := report.ReadFile(jsonFile)
			if err != nil || len(r.Results) != 1 || r.Results[0].Sections["rating"] == nil {
				continue
			}
			wantPage, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			ciphers := 96
			if strings.Contains(r.OpenSSL, "1.0.2-bad") {
				ciphers = 179
			}
			var got bytes.Buffer
			if err := Render(&got, r, Options{AsTestsslSh: true, Ciphers: ciphers}); err != nil {
				t.Fatalf("%s: %v", file, err)
			}
			pages++
			if *outDir != "" {
				if err := os.WriteFile(filepath.Join(*outDir, filepath.Base(filepath.Dir(file))+"-"+filepath.Base(file)), got.Bytes(), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			w, g := lines(string(wantPage)), lines(got.String())
			count := map[string]int{}
			for _, l := range g {
				count[l]++
			}
			for _, l := range w {
				want++
				if count[l] > 0 {
					count[l]--
					have++
				} else {
					missing[normal(l)]++
				}
			}
			for l, n := range count {
				if n > 0 {
					extra[normal(l)] += n
				}
			}
		}
	}
	if pages == 0 {
		t.Skip("no pages")
	}
	t.Logf("%d pages: %d of %d lines identical (%.2f%%)", pages, have, want, 100*float64(have)/float64(want))
	if *showDiff > 0 {
		t.Log("missing (testssl.sh's lines the rendered page lacks):\n" + top(missing, *showDiff))
		t.Log("extra (rendered lines testssl.sh's page lacks):\n" + top(extra, *showDiff))
	}
}

// lines splits a page into lines, only those of -htmlsection if set.
func lines(page string) []string {
	// testssl.sh prints the Start banner some seconds after the startTime it records
	page = reClock.ReplaceAllString(page, "$1 hh:mm:ss (UTC offset")
	all := strings.Split(page, "\n")
	if *section == "" {
		return all
	}
	var out []string
	in := false
	for _, l := range all {
		if strings.HasPrefix(l, `<span style="text-decoration:underline;font-weight:bold;">`) {
			in = strings.Contains(l, *section)
		}
		if in {
			out = append(out, l)
		}
	}
	return out
}

var reClock = regexp.MustCompile(`(\d{4}-\d\d-\d\d) \d\d:\d\d:\d\d \(UTC offset`)

var reDigits = regexp.MustCompile(`[0-9A-F]{16,}|\d+`)

func normal(l string) string {
	if len(l) > 220 {
		l = l[:220]
	}
	return reDigits.ReplaceAllString(l, "#")
}

func top(m map[string]int, n int) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return m[keys[i]] > m[keys[j]] || m[keys[i]] == m[keys[j]] && keys[i] < keys[j] })
	var b strings.Builder
	for i, k := range keys {
		if i == n {
			break
		}
		fmt.Fprintf(&b, "%6d  %s\n", m[k], k)
	}
	return b.String()
}

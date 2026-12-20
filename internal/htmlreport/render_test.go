// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package htmlreport

import (
	"os"
	"strings"
	"testing"

	"go.chief.tools/testssl.go/internal/report"
	"go.chief.tools/testssl.go/upstream"
)

func loadReport(t *testing.T, path string) *report.Report {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	r, err := report.Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// TestRenderLab renders lab reports and compares them with the pages testssl.sh wrote in the same run. Only the
// Start line's clock may differ: testssl.sh prints it after its pre-checks, the report has the earlier start.
func TestRenderLab(t *testing.T) {
	for _, tc := range []struct {
		name    string
		ciphers int
	}{
		{"lab-C1-1.0.2-bad", 179},
		{"lab-P0-3.5.9", 96},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := loadReport(t, "testdata/"+tc.name+".json")
			var b strings.Builder
			if err := Render(&b, r, Options{AsTestsslSh: true, Ciphers: tc.ciphers}); err != nil {
				t.Fatal(err)
			}
			want, err := os.ReadFile("testdata/" + tc.name + ".html")
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Split(b.String(), "\n")
			lines := strings.Split(string(want), "\n")
			for i := 0; i < max(len(got), len(lines)); i++ {
				var g, w string
				if i < len(got) {
					g = reClock.ReplaceAllString(got[i], "$1 hh:mm:ss (UTC offset")
				}
				if i < len(lines) {
					w = reClock.ReplaceAllString(lines[i], "$1 hh:mm:ss (UTC offset")
				}
				if g != w {
					t.Errorf("line %d:\n got %q\nwant %q", i+1, g, w)
				}
			}
		})
	}
}

// TestRenderTestsslGo checks the banner of testssl.go's own page: it names testssl.go and the testssl.sh version
// and commit it is based on.
func TestRenderTestsslGo(t *testing.T) {
	r := loadReport(t, "testdata/lab-C1-1.0.2-bad.json")
	var b strings.Builder
	if err := Render(&b, r, Options{Version: "v1.2.3", Ciphers: 179}); err != nil {
		t.Fatal(err)
	}
	page := b.String()
	for _, want := range []string{
		"<!-- This file was created with testssl.go v1.2.3, based on testssl.sh " + upstream.Version + " " +
			upstream.ShortCommit() + ". https://go.chief.tools/testssl.go -->",
		"<title>testssl.go</title>",
		`<span style="font-weight:bold;">testssl.go</span> version <span style="font-weight:bold;">v1.2.3</span>`,
		`  based on <span style="font-weight:bold;">testssl.sh</span> version <span style="font-weight:bold;">` +
			upstream.Version + `</span> (<span style="color:#71767a;">` + upstream.ShortCommit() + `</span>) from `,
		"https://go.chief.tools/testssl.go/issues",
		"  Using <i>OpenSSL 1.0.2-bad (Mar 28 2025)</i>  [~179 ciphers]",
		`<span style="font-weight:bold;"> Overall Grade                </span>`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(page, "created with testssl.sh") {
		t.Error("page says it was created with testssl.sh")
	}
}

func TestRenderInterrupted(t *testing.T) {
	r := &report.Report{OpenSSL: "OpenSSL 1.0.2-bad from Fri Mar 28 16:54:51 2025",
		Loose: []report.Finding{{ID: "scanProblem", Severity: "FATAL", Finding: "connect: connection refused"}}}
	var b strings.Builder
	if err := Render(&b, r, Options{Version: "v1"}); err != nil {
		t.Fatal(err)
	}
	page := b.String()
	if !strings.Contains(page, "Fatal error: connect: connection refused") || strings.Contains(page, "Done testing") ||
		!strings.HasSuffix(page, "</pre>\n</body>\n</html>\n") {
		t.Errorf("page of an interrupted scan:\n%s", page)
	}
	if err := Render(&b, &report.Report{Results: make([]report.ScanResult, 2)}, Options{}); err == nil {
		t.Error("Render of two scan results succeeded")
	}
}

func TestAlignedMaxWidth(t *testing.T) {
	sp := strings.Repeat(" ", 30)
	word := func(c string, n int) string { return strings.Repeat(c, n) }
	for _, tc := range []struct{ name, text, want string }{
		{"short", "a b c", "a b c"},
		{"break at the last space", word("a", 30) + " " + word("b", 30) + " c",
			word("a", 30) + "\n" + sp + word("b", 30) + " c"},
		// No space within the 50 columns: the line ends at the first space, which is skipped (before
		// testssl.sh's 07165db0 the line kept it and the next one lost its first character), unless the
		// space ends the text.
		{"long word", word("a", 50) + " bcd", word("a", 50) + "\n" + sp + "bcd"},
		{"long word, trailing space", word("a", 50) + " ", word("a", 50) + " "},
		{"long word without space", word("a", 60), word("a", 60)},
	} {
		if got := alignedMaxWidth(tc.text, sp, termWidth); got != tc.want {
			t.Errorf("%s: alignedMaxWidth\n got %q\nwant %q", tc.name, got, tc.want)
		}
	}
}

func TestByEntry(t *testing.T) {
	var p page
	list := strings.Repeat("ECDSA+SHA256 ", 5)
	p.byEntry(list, indent30, termWidth, p.bold)
	want := strings.Repeat(`<span style="font-weight:bold;">ECDSA+SHA256</span> `, 3) + "\n" + indent30 +
		strings.Repeat(`<span style="font-weight:bold;">ECDSA+SHA256</span> `, 2)
	if got := p.b.String(); got != want {
		t.Errorf("byEntry\n got %q\nwant %q", got, want)
	}
}

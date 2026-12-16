// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

// Command reportdiff compares JSON reports of testssl.sh and testssl-go of the same server, section by
// section and finding by finding in order. The header (invocation, times, versions) isn't compared, nor the
// text of the findings that depend on the moment of the scan (-volatile): only their severity is. Exit
// status 1 when they differ.
//
//	reportdiff testssl.sh.json testssl-go.json
//	reportdiff -pairs DIR
//
// With -pairs it compares every pair of DIR/X.sh.json and DIR/X.go.json, the reports of Cert Chief's shadow
// mode (docs/shadow.md), and counts the differences per finding ID. testssl.sh's report is upgraded to the
// texts of the testssl.sh commit testssl.go follows first (oracle.Upgrade), since Cert Chief's image may be
// older.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/chieftools/testssl.go/internal/oracle"
	"github.com/chieftools/testssl.go/internal/report"
)

// volatilePairs are the IDs whose text can change between two scans minutes apart.
const volatilePairs = "HTTP_clock_skew,HTTP_headerTime,HTTP_headerAge,TLS_timestamp,cert_expirationStatus"

func main() {
	volatile := flag.String("volatile", "", "finding IDs whose text depends on the moment of the scan: only their severity is compared "+
		"(default HTTP_clock_skew,HTTP_headerTime, with -pairs "+volatilePairs+")")
	quiet := flag.Bool("q", false, "print only the number of differences")
	pairs := flag.String("pairs", "", "compare every X.sh.json in this directory with its X.go.json and count the differences per ID")
	examples := flag.Int("examples", 3, "with -pairs, the differences to show per ID")
	flag.Parse()
	if *volatile == "" {
		*volatile = "HTTP_clock_skew,HTTP_headerTime"
		if *pairs != "" {
			*volatile = volatilePairs
		}
	}
	skip := map[string]bool{}
	for _, id := range strings.Split(*volatile, ",") {
		skip[id] = true
	}
	if *pairs != "" {
		if flag.NArg() != 0 {
			usage()
		}
		if comparePairs(*pairs, skip, *examples) {
			os.Exit(1)
		}
		return
	}
	if flag.NArg() != 2 {
		usage()
	}
	want, got := read(flag.Arg(0)), read(flag.Arg(1))
	diffs := compare(want, got, skip)
	if !*quiet {
		for _, d := range diffs {
			fmt.Println(d)
		}
	}
	fmt.Printf("%d differences (want %s, got %s)\n", len(diffs), flag.Arg(0), flag.Arg(1))
	if len(diffs) > 0 {
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: reportdiff [-volatile IDs] [-q] want.json got.json\n       reportdiff [-volatile IDs] [-examples N] -pairs DIR")
	os.Exit(2)
}

func read(file string) *report.Report {
	r, err := report.ReadFile(file)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	return r
}

// comparePairs prints the differences of the shadow pairs in dir per ID and reports whether there were any.
func comparePairs(dir string, volatile map[string]bool, examples int) bool {
	files, _ := filepath.Glob(filepath.Join(dir, "*.sh.json"))
	var compared, identical int
	perID := map[string][]string{}
	for _, shFile := range files {
		name := strings.TrimSuffix(filepath.Base(shFile), ".sh.json")
		goFile := filepath.Join(dir, name+".go.json")
		if _, err := os.Stat(goFile); err != nil {
			continue
		}
		want, err := report.ReadFile(shFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", shFile, err)
			continue
		}
		got, err := report.ReadFile(goFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", goFile, err)
			continue
		}
		for i := range want.Results {
			oracle.Upgrade(&want.Results[i])
		}
		compared++
		diffs := compare(want, got, volatile)
		if len(diffs) == 0 {
			identical++
		}
		seen := map[string]bool{}
		for _, d := range diffs {
			key := d.key()
			if !seen[key] {
				seen[key] = true
				perID[key] = append(perID[key], name+" "+d.String())
			}
		}
	}
	if compared == 0 {
		fmt.Printf("no pairs in %s\n", dir)
		return false
	}
	fmt.Printf("%d of %d pairs identical (%.2f%%)\n", identical, compared, 100*float64(identical)/float64(compared))
	keys := make([]string, 0, len(perID))
	for k := range perID {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if len(perID[keys[i]]) != len(perID[keys[j]]) {
			return len(perID[keys[i]]) > len(perID[keys[j]])
		}
		return keys[i] < keys[j]
	})
	for _, k := range keys {
		fmt.Printf("  %-50s %d\n", k, len(perID[k]))
		for i, ex := range perID[k] {
			if i == examples {
				break
			}
			fmt.Printf("      %s\n", strings.ReplaceAll(ex, "\n", "\n      "))
		}
	}
	return identical < compared
}

// diff is one difference: a finding of section where that is missing, extra or different, or a difference of
// the scan result itself (id empty).
type diff struct {
	where, id string
	text      string
}

// key groups differences for -pairs: the section and the ID without its certificate number.
func (d diff) key() string {
	if d.id == "" {
		return d.where
	}
	id, _, _ := strings.Cut(d.id, " <")
	return d.where + " " + id
}

func (d diff) String() string {
	if strings.HasPrefix(d.text, "\n") {
		return d.where + ":" + d.text
	}
	return d.where + ": " + d.text
}

func compare(want, got *report.Report, volatile map[string]bool) []diff {
	var out []diff
	findings := func(where string, w, g []report.Finding) {
		for i := 0; i < len(w) || i < len(g); i++ {
			switch {
			case i >= len(g):
				out = append(out, diff{where, w[i].ID, "missing " + line(w[i])})
			case i >= len(w):
				out = append(out, diff{where, g[i].ID, "extra   " + line(g[i])})
			case w[i] == g[i]:
			case w[i].ID == g[i].ID && volatile[w[i].ID] && w[i].Severity == g[i].Severity:
			default:
				out = append(out, diff{where, w[i].ID, "\n  want " + line(w[i]) + "\n  got  " + line(g[i])})
			}
		}
	}
	findings("clientProblem", want.ClientProblems, got.ClientProblems)
	findings("loose", want.Loose, got.Loose)
	if len(want.Results) != len(got.Results) {
		out = append(out, diff{"scanResult", "", fmt.Sprintf("%d scan results, want %d", len(got.Results), len(want.Results))})
		return out
	}
	for i := range want.Results {
		w, g := &want.Results[i], &got.Results[i]
		for _, f := range [][3]string{{"targetHost", w.TargetHost, g.TargetHost}, {"ip", w.IP, g.IP},
			{"port", w.Port, g.Port}, {"rDNS", w.RDNS, g.RDNS}, {"service", w.Service, g.Service}} {
			if f[1] != f[2] {
				out = append(out, diff{f[0], "", fmt.Sprintf("got %q, want %q", f[2], f[1])})
			}
		}
		for _, name := range report.Sections {
			ws, wok := w.Sections[name]
			gs, gok := g.Sections[name]
			if wok != gok {
				out = append(out, diff{"section " + name, "", fmt.Sprintf("present %v, want %v", gok, wok)})
				continue
			}
			findings(name, ws, gs)
		}
	}
	return out
}

func line(f report.Finding) string {
	s := f.ID + " " + f.Severity
	if f.CVE != "" {
		s += " " + f.CVE
	}
	if f.CWE != "" {
		s += " " + f.CWE
	}
	if f.Hint != "" {
		s += " hint " + f.Hint
	}
	return s + " " + f.Finding
}

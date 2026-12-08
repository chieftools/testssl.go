// Command reportdiff compares two JSON reports, testssl.sh's and testssl-go's of the same server, section by
// section and finding by finding in order. The header (invocation, times, versions) isn't compared, nor the
// text of the findings that depend on the moment of the scan (-volatile). Exit status 1 when they differ.
//
//	reportdiff testssl.sh.json testssl-go.json
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/chieftools/testssl.go/internal/report"
)

func main() {
	volatile := flag.String("volatile", "HTTP_clock_skew,HTTP_headerTime",
		"finding IDs whose text depends on the moment of the scan: only their severity is compared")
	quiet := flag.Bool("q", false, "print only the number of differences")
	flag.Parse()
	if flag.NArg() != 2 {
		fmt.Fprintln(os.Stderr, "usage: reportdiff [-volatile IDs] [-q] want.json got.json")
		os.Exit(2)
	}
	want, err := report.ReadFile(flag.Arg(0))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	got, err := report.ReadFile(flag.Arg(1))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	skip := map[string]bool{}
	for _, id := range strings.Split(*volatile, ",") {
		skip[id] = true
	}
	lines := compare(want, got, skip)
	if !*quiet {
		for _, l := range lines {
			fmt.Println(l)
		}
	}
	fmt.Printf("%d differences (want %s, got %s)\n", len(lines), flag.Arg(0), flag.Arg(1))
	if len(lines) > 0 {
		os.Exit(1)
	}
}

func compare(want, got *report.Report, volatile map[string]bool) []string {
	var out []string
	add := func(format string, a ...any) { out = append(out, fmt.Sprintf(format, a...)) }
	findings := func(where string, w, g []report.Finding) {
		for i := 0; i < len(w) || i < len(g); i++ {
			switch {
			case i >= len(g):
				add("%s: missing %s", where, line(w[i]))
			case i >= len(w):
				add("%s: extra   %s", where, line(g[i]))
			case w[i] == g[i]:
			case w[i].ID == g[i].ID && volatile[w[i].ID] && w[i].Severity == g[i].Severity:
			default:
				add("%s:\n  want %s\n  got  %s", where, line(w[i]), line(g[i]))
			}
		}
	}
	findings("clientProblem", want.ClientProblems, got.ClientProblems)
	findings("loose", want.Loose, got.Loose)
	if len(want.Results) != len(got.Results) {
		add("%d scan results, want %d", len(got.Results), len(want.Results))
		return out
	}
	for i := range want.Results {
		w, g := &want.Results[i], &got.Results[i]
		for _, f := range [][3]string{{"targetHost", w.TargetHost, g.TargetHost}, {"ip", w.IP, g.IP},
			{"port", w.Port, g.Port}, {"rDNS", w.RDNS, g.RDNS}, {"service", w.Service, g.Service}} {
			if f[1] != f[2] {
				add("%s: got %q, want %q", f[0], f[2], f[1])
			}
		}
		for _, name := range report.Sections {
			ws, wok := w.Sections[name]
			gs, gok := g.Sections[name]
			if wok != gok {
				add("section %s: present %v, want %v", name, gok, wok)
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

// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

// Command corpuscheck compares what testssl.go computes with real testssl.sh reports.
//
// For every report in a directory it rebuilds the server model from the findings (package oracle), computes
// the findings again and diffs them with the report. The reports themselves are not part of this repository:
// they are scans of real servers, see docs/corpus.md.
//
//	go run ./cmd/corpuscheck -dir ~/corpus/r -section rating
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/chieftools/testssl.go/internal/cipherlists"
	"github.com/chieftools/testssl.go/internal/clientsim"
	"github.com/chieftools/testssl.go/internal/fs"
	"github.com/chieftools/testssl.go/internal/oracle"
	"github.com/chieftools/testssl.go/internal/preferences"
	"github.com/chieftools/testssl.go/internal/protocols"
	"github.com/chieftools/testssl.go/internal/rating"
	"github.com/chieftools/testssl.go/internal/report"
	"github.com/chieftools/testssl.go/internal/serverdefaults"
	"github.com/chieftools/testssl.go/internal/vulns"
)

func main() {
	dir := flag.String("dir", "", "directory with testssl.sh JSON reports (*.json, may be gzipped)")
	version := flag.String("version", "3.3dev", "only reports of this testssl.sh version")
	since := flag.String("since", "", "only reports started at or after this date (2006-01-02), to leave out reports of an older 3.3dev")
	section := flag.String("section", "rating", "section to check (rating, ciphers, fs, serverdefaults, clientsim, vulns, protocols, preferences)")
	examples := flag.Int("examples", 3, "examples to show per mismatching ID")
	flag.Parse()
	if *dir == "" || (*section != "rating" && *section != "ciphers" && *section != "fs" && *section != "serverdefaults" && *section != "clientsim" && *section != "vulns" && *section != "protocols" && *section != "preferences") {
		flag.Usage()
		os.Exit(2)
	}

	files, _ := filepath.Glob(filepath.Join(*dir, "*.json"))
	var results, identical int
	mismatch := map[string]int{}
	shown := map[string][]string{}
	for _, file := range files {
		rep, err := report.ReadFile(file)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", file, err)
			continue
		}
		if !strings.HasPrefix(rep.Version, *version) {
			continue
		}
		if *since != "" && !startedSince(rep.StartTime, *since) {
			continue
		}
		for i := range rep.Results {
			sr := &rep.Results[i]
			oracle.Upgrade(sr)
			want := sr.Sections["rating"]
			if len(want) == 0 {
				continue
			}
			var got []report.Finding
			m := oracle.FromScanResult(sr)
			if *section == "clientsim" {
				// The report's answers stand in for the handshakes: Simulate has to work out every
				// client's answer from the ones it replays, and the section has to come out as written.
				want = sr.Sections["browserSimulations"]
				truth := m.ClientSims
				clients := clientsim.Clients(m.Service)
				if len(truth) == 0 || len(truth) != len(want) || len(clients) != len(want) {
					// older 3.3dev commits: no key exchange in the findings, or another client list
					skipped++
					continue
				}
				answers, n, err := clientsim.Simulate(clients, m, func(c clientsim.Client) (clientsim.Answer, error) {
					a, ok := truth[c.Short]
					if !ok {
						return a, fmt.Errorf("no answer for %s", c.Short)
					}
					return a, nil
				})
				if err != nil {
					skipped++
					continue
				}
				replays += n
				m.ClientSims = answers
				got = clientsim.Findings(m)
			} else if *section == "fs" {
				want = sr.Sections["fs"]
				if len(want) == 0 {
					continue
				}
				got = fs.Findings(m)
				if ids(want) != ids(got) {
					mismatch["(order)"]++
				}
			} else if *section == "serverdefaults" {
				want = sr.Sections["serverDefaults"]
				if len(want) == 0 {
					continue
				}
				got = serverdefaults.Findings(m, certChief)
				if ids(want) != ids(got) {
					mismatch["(order)"]++
					if len(shown["(order)"]) < *examples {
						shown["(order)"] = append(shown["(order)"], fmt.Sprintf("%s %s: got %s", filepath.Base(file), sr.IP, ids(got)))
					}
				}
			} else if *section == "protocols" {
				// the pretest and the protocols section, NPN, ALPN and QUIC included
				want = append(append([]report.Finding{}, sr.Sections["pretest"]...), sr.Sections["protocols"]...)
				if len(sr.Sections["protocols"]) == 0 {
					continue
				}
				got = append(protocols.Pretest(m), protocols.Findings(m)...)
				if ids(want) != ids(got) {
					mismatch["(order)"]++
				}
			} else if *section == "preferences" {
				want = sr.Sections["serverPreferences"]
				if len(want) == 0 {
					continue
				}
				got = preferences.Findings(m)
				if ids(want) != ids(got) {
					mismatch["(order)"]++
				}
			} else if *section == "ciphers" {
				want = sr.Sections["ciphers"]
				if len(want) == 0 {
					continue
				}
				got = cipherlists.Findings(m)
				if ids(want) != ids(got) {
					mismatch["(order)"]++
				}
			} else if *section == "vulns" {
				want = sr.Sections["vulnerabilities"]
				if len(want) == 0 {
					continue
				}
				got = vulns.Findings(m)
				for _, id := range vulns.Needs(m) {
					probes[id]++
				}
				if ids(want) != ids(got) {
					mismatch["(order)"]++
					if len(shown["(order)"]) < *examples {
						shown["(order)"] = append(shown["(order)"], fmt.Sprintf("%s %s: got %s", filepath.Base(file), sr.IP, ids(got)))
					}
				}
			} else {
				got = rating.Rate(m)
			}
			results++
			diffs := diff(want, got)
			if len(diffs) == 0 {
				identical++
				continue
			}
			for id, d := range diffs {
				key := numbered.ReplaceAllString(hostCert.ReplaceAllString(id, ""), " <#n>")
				mismatch[key]++
				if len(shown[key]) < *examples {
					shown[key] = append(shown[key], fmt.Sprintf("%s %s: %s %s", filepath.Base(file), sr.IP, id, d))
				}
			}
		}
	}

	if *section == "clientsim" {
		fmt.Printf("handshakes: %.2f per scan result, %d scan results skipped (older client list or findings)\n",
			float64(replays)/float64(max(results, 1)), skipped)
	}
	if *section == "vulns" {
		total := 0
		for _, n := range probes {
			total += n
		}
		fmt.Printf("probes needed: %.2f per scan result:", float64(total)/float64(max(results, 1)))
		for _, id := range sortedByCount(probes) {
			fmt.Printf(" %s %d", id, probes[id])
		}
		fmt.Println()
	}
	fmt.Printf("%s: %d of %d scan results identical (%.2f%%)\n", *section, identical, results, 100*float64(identical)/float64(max(results, 1)))
	ids := make([]string, 0, len(mismatch))
	for id := range mismatch {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		return mismatch[ids[i]] > mismatch[ids[j]] || mismatch[ids[i]] == mismatch[ids[j]] && ids[i] < ids[j]
	})
	for _, id := range ids {
		fmt.Printf("  %-34s %5d\n", id, mismatch[id])
		for _, ex := range shown[id] {
			fmt.Printf("      %s\n", ex)
		}
	}
}

var replays, skipped int

// probes counts per check how many servers need a dedicated probe for it (section vulns).
var probes = map[string]int{}

func sortedByCount(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return m[keys[i]] > m[keys[j]] || m[keys[i]] == m[keys[j]] && keys[i] < keys[j] })
	return keys
}

func normalize(fs []report.Finding) []report.Finding {
	out := make([]report.Finding, len(fs))
	for i, f := range fs {
		f.Finding = strings.Join(strings.Fields(f.Finding), " ")
		out[i] = f
	}
	return out
}

func diff(want, got []report.Finding) map[string]string {
	w := map[string]report.Finding{}
	g := map[string]report.Finding{}
	for _, f := range want {
		w[f.ID] = f
	}
	for _, f := range got {
		g[f.ID] = f
	}
	out := map[string]string{}
	for id, wf := range w {
		gf, ok := g[id]
		switch {
		case !ok:
			out[id] = fmt.Sprintf("missing, want %s %q", wf.Severity, wf.Finding)
		case gf.Severity != wf.Severity || gf.Finding != wf.Finding:
			out[id] = fmt.Sprintf("got %s %q, want %s %q", gf.Severity, gf.Finding, wf.Severity, wf.Finding)
		case gf.CVE != wf.CVE || gf.CWE != wf.CWE:
			out[id] = fmt.Sprintf("got CVE %q CWE %q, want %q %q", gf.CVE, gf.CWE, wf.CVE, wf.CWE)
		}
	}
	for id, gf := range g {
		if _, ok := w[id]; !ok {
			out[id] = fmt.Sprintf("extra %s %q", gf.Severity, gf.Finding)
		}
	}
	return out
}

func ids(fs []report.Finding) string {
	var out []string
	for _, f := range fs {
		out = append(out, f.ID)
	}
	return strings.Join(out, " ")
}

// startedSince reports whether a report's startTime (Unix seconds) is at or after the date.
func startedSince(start, date string) bool {
	t, err := time.Parse("2006-01-02", date)
	if err != nil {
		fmt.Fprintln(os.Stderr, "corpuscheck: -since:", err)
		os.Exit(2)
	}
	sec, err := strconv.ParseInt(start, 10, 64)
	return err == nil && sec >= t.Unix()
}

// certChief are the options Cert Chief runs testssl.sh with (DAYS2WARN1=14 DAYS2WARN2=7).
var certChief = serverdefaults.Options{DaysWarn1: 14, DaysWarn2: 7, DaysValidShortLived: 10}

var (
	hostCert = regexp.MustCompile(` <hostCert#\d+>`)
	numbered = regexp.MustCompile(` <#\d+>`)
)

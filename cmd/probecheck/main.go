// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

// Command probecheck scans a lab server with the probe engine and compares the result with a testssl.sh
// report of the same server: the model rebuilt from it (protocols, cipher suites per protocol in order,
// their key exchange, the cipher order), the pretest, protocols (NPN, ALPN and QUIC included) and
// serverPreferences sections, the fs section, serverDefaults, the service, headerResponse, the
// vulnerabilities and browserSimulations.
// Only for servers you run yourself.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/chieftools/testssl.go/internal/clientsim"
	"github.com/chieftools/testssl.go/internal/fs"
	"github.com/chieftools/testssl.go/internal/headers"
	"github.com/chieftools/testssl.go/internal/model"
	"github.com/chieftools/testssl.go/internal/oracle"
	"github.com/chieftools/testssl.go/internal/ossl"
	"github.com/chieftools/testssl.go/internal/preferences"
	"github.com/chieftools/testssl.go/internal/probe"
	"github.com/chieftools/testssl.go/internal/protocols"
	"github.com/chieftools/testssl.go/internal/report"
	"github.com/chieftools/testssl.go/internal/serverdefaults"
	"github.com/chieftools/testssl.go/internal/vulns"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:44331", "server address")
	sni := flag.String("sni", "localhost", "server name to send")
	rep := flag.String("report", "", "testssl.sh JSON report of the same server to compare with")
	path := flag.String("path", "/", "URL path of the HTTP request")
	ua := flag.String("user-agent", "", "user agent of the HTTP request (default testssl.sh's)")
	build := flag.String("openssl", ossl.Default.Name, "OpenSSL build testssl.sh ran with: 1.0.2-bad or 3.5.9")
	flag.Parse()
	b := ossl.ByName(*build)
	if b == nil {
		log.Fatalf("unknown OpenSSL build %q", *build)
	}

	d := probe.NewDialer()
	d.Timeout = 5 * time.Second
	sc := &probe.Scan{D: d, Target: probe.Target{Addr: *addr, SNI: *sni}, OpenSSL: b}
	s := &model.Server{}
	start := time.Now()
	if err := sc.Ciphers(context.Background(), s); err != nil {
		log.Fatal(err)
	}
	cipherConns := d.Conns()
	if err := sc.Protocols(context.Background(), s); err != nil {
		log.Fatal(err)
	}
	protoConns := d.Conns() - cipherConns
	cipherConns = d.Conns()
	if err := sc.FS(context.Background(), s); err != nil {
		log.Fatal(err)
	}
	fsConns := d.Conns() - cipherConns
	s.Hostname = *sni
	if err := sc.Certs(context.Background(), s); err != nil {
		log.Fatal(err)
	}
	certConns := d.Conns() - cipherConns - fsConns
	if err := sc.Defaults(context.Background(), s); err != nil {
		log.Fatal(err)
	}
	defConns := d.Conns() - cipherConns - fsConns - certConns
	if err := sc.HTTP(context.Background(), s, probe.HTTPOptions{Path: *path, Host: *sni, UserAgent: *ua}); errors.Is(err, probe.ErrHTTPUnsupported) {
		fmt.Println("HTTP request not possible yet:", err)
	} else if err != nil {
		log.Fatal(err)
	}
	hopt := headers.Options{AssumeHTTP: true}
	headers.Facts(s, hopt)
	_, s.Service = headers.ServiceFinding(s, hopt)
	quicConns := d.Conns()
	if err := sc.QUIC(context.Background(), s); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("protocols: %d connections (pretest, downgrades, TLS 1.3 drafts, NPN, ALPN), QUIC %d\n", protoConns, d.Conns()-quicConns)
	vulnStart := d.Conns()
	skipVulns := map[string]bool{} // the probes not supported yet, left out of the comparison
	if err := sc.Vulns(context.Background(), s, probe.HTTPOptions{Path: *path, Host: *sni, UserAgent: *ua}); errors.Is(err, probe.ErrProbeUnsupported) {
		fmt.Println("vulnerabilities:", err)
		if _, list, ok := strings.Cut(err.Error(), ": "); ok {
			for _, id := range strings.Split(list, ", ") {
				skipVulns[id] = true
			}
		}
	} else if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("vulnerability probes: %d connections\n", d.Conns()-vulnStart)
	simStart := d.Conns()
	sims, err := sc.ClientSim(context.Background(), s)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("client simulation: %d handshakes for %d clients, %d connections\n", sims, len(s.ClientSims), d.Conns()-simStart)
	fmt.Printf("testssl.go: %d connections (%d protocols and ciphers, %d run_fs, %d certificates, %d other server defaults, %d HTTP), %v\n",
		d.Conns(), cipherConns, fsConns, certConns, defConns, d.Conns()-cipherConns-fsConns-certConns-defConns, time.Since(start).Round(time.Millisecond))
	if *rep == "" {
		fmt.Print(strings.Join(append(describe(s), findings(fs.Findings(s))...), "\n"), "\n")
		return
	}
	r, err := report.ReadFile(*rep)
	if err != nil {
		log.Fatal(err)
	}
	sr := &r.Results[0]
	oracle.Upgrade(sr)
	// compare the sections the report has: protocols and server preferences (-p -P), forward secrecy (-f)
	var got, want []string
	if len(sr.Sections["protocols"]) > 0 {
		got, want = describe(s), describe(oracle.FromScanResult(sr))
		got = append(got, fullFindings(append(protocols.Pretest(s), protocols.Findings(s)...), nil, 0, 0)...)
		want = append(want, fullFindings(append(append([]report.Finding{}, sr.Sections["pretest"]...), sr.Sections["protocols"]...), nil, 0, 0)...)
	}
	if len(sr.Sections["serverPreferences"]) > 0 {
		got = append(got, fullFindings(preferences.Findings(s), nil, 0, 0)...)
		want = append(want, fullFindings(sr.Sections["serverPreferences"], nil, 0, 0)...)
	}
	if len(sr.Sections["fs"]) > 0 {
		got = append(got, findings(fs.Findings(s))...)
		want = append(want, findings(sr.Sections["fs"])...)
	}
	if len(sr.Sections["serverDefaults"]) > 0 {
		// the time of the scan, for expiry, comes from the report
		_, s.Service = headers.ServiceFinding(s, hopt)
		s.ScanTime = oracle.FromScanResult(sr).ScanTime
		got = append(got, findings(serverdefaults.Findings(s, serverdefaults.DefaultOptions()))...)
		want = append(want, findings(sr.Sections["serverDefaults"])...)
	}
	if sr.Service != "" || len(sr.Sections["headerResponse"]) > 0 {
		f, _ := headers.ServiceFinding(s, hopt)
		got = append(got, "service "+f.Finding)
		want = append(want, "service "+sr.Service)
		if len(sr.Sections["headerResponse"]) > 0 {
			hr := headers.Findings(s, hopt)
			// a fixed Date gives a skew that moves with the local time: testssl.sh's is from start to start+scanTime
			var shift, slack int64
			if s.HTTP != nil {
				start, _ := strconv.ParseInt(sr.StartTime, 10, 64)
				took, _ := r.ScanTime.Int64()
				shift, slack = s.HTTP.Now-start, took+2
			}
			got = append(got, fullFindings(hr, sr.Sections["headerResponse"], shift, slack)...)
			want = append(want, fullFindings(sr.Sections["headerResponse"], nil, 0, 0)...)
			// the rating's HSTS warning, from the header and from the report's finding
			headers.Facts(s, hopt)
			got = append(got, fmt.Sprintf("fact HSTS %q", s.HSTS))
			want = append(want, fmt.Sprintf("fact HSTS %q", oracle.FromScanResult(sr).HSTS))
		}
	}
	if len(sr.Sections["vulnerabilities"]) > 0 {
		got = append(got, fullFindings(vulns.Findings(s), nil, 0, 0)...)
		var ws []report.Finding
		for _, f := range sr.Sections["vulnerabilities"] {
			if !skipVulns[f.ID] {
				ws = append(ws, f)
			}
		}
		want = append(want, fullFindings(ws, nil, 0, 0)...)
	}
	if len(sr.Sections["browserSimulations"]) > 0 {
		got = append(got, fullFindings(clientsim.Findings(s), nil, 0, 0)...)
		want = append(want, fullFindings(sr.Sections["browserSimulations"], nil, 0, 0)...)
	}
	diff := 0
	for i := 0; i < len(got) || i < len(want); i++ {
		g, w := at(got, i), at(want, i)
		mark := "  "
		if g != w {
			mark = "≠ "
			diff++
		}
		fmt.Printf("%s%-60s %s\n", mark, g, w)
	}
	fmt.Printf("%d differences (left testssl.go, right testssl.sh)\n", diff)
	if diff > 0 {
		os.Exit(1)
	}
}

// findings are report findings as lines: ID, severity, text (shortened).
func findings(fs []report.Finding) []string {
	var out []string
	for _, f := range fs {
		text := f.Finding
		if len(text) > 70 {
			text = text[:70] + "…"
		}
		out = append(out, fmt.Sprintf("%s %s %s", f.ID, f.Severity, text))
	}
	return out
}

// fullFindings are findings as lines without shortening. The clock skew is measured at a different moment by
// each tool: it prints like the other one's (like) when it is within 2 seconds of it (a Date of the moment),
// or when the difference is the time between the two scans (shift, up to slack later: a fixed Date).
func fullFindings(fs, like []report.Finding, shift, slack int64) []string {
	var out []string
	for i, f := range fs {
		text := f.Finding
		if f.ID == "HTTP_clock_skew" && i < len(like) && like[i].ID == f.ID {
			if a, b, ok := skews(text, like[i].Finding); ok && (a-b <= 2 && b-a <= 2 || a-b+shift >= -2 && a-b+shift <= slack) {
				text = like[i].Finding
			}
		}
		// the server's current time differs between the two scans
		if f.ID == "HTTP_headerTime" && i < len(like) && like[i].ID == f.ID {
			if a, b, ok := skews(text, like[i].Finding); ok && a-b <= 3600 && b-a <= 3600 {
				text = like[i].Finding
			}
		}
		if f.CWE != "" {
			text += " [" + f.CWE + "]"
		}
		out = append(out, fmt.Sprintf("%s %s %s", f.ID, f.Severity, text))
	}
	return out
}

func skews(a, b string) (int64, int64, bool) {
	var x, y int64
	_, e1 := fmt.Sscanf(strings.TrimPrefix(a, "+"), "%d", &x)
	_, e2 := fmt.Sscanf(strings.TrimPrefix(b, "+"), "%d", &y)
	return x, y, e1 == nil && e2 == nil && strings.Contains(a, "±") == strings.Contains(b, "±")
}

func at(l []string, i int) string {
	if i < len(l) {
		return l[i]
	}
	return ""
}

// describe lists the facts the probe measures, one per line.
func describe(s *model.Server) []string {
	var out []string
	for _, p := range model.Protocols {
		out = append(out, fmt.Sprintf("%s %s", p.Name(), map[model.Offer]string{model.Unknown: "?", model.Offered: "offered", model.NotOffered: "not offered"}[s.Protocols[p]]))
	}
	out = append(out, fmt.Sprintf("tls1_2 absence %d", s.TLS12))
	for _, p := range model.Protocols {
		cs := s.CiphersFor(p)
		if len(cs) == 0 {
			continue
		}
		order := s.Order[p]
		if order == model.OrderClient || order == model.OrderUnknown {
			// the order testssl.sh lists for a client-chosen or unknown order is its own, not the server's
			sort.Slice(cs, func(i, j int) bool { return cs[i].Code < cs[j].Code })
		}
		out = append(out, fmt.Sprintf("%s order %s", p.Name(), map[model.CipherOrder]string{model.OrderUnknown: "?", model.OrderServer: "server", model.OrderServerChaCha: "server, ChaCha20 prioritized", model.OrderClient: "client"}[order]))
		for _, c := range cs {
			kx := c.KxAlgo
			if c.KxBits > 0 {
				kx += fmt.Sprint(" ", c.KxBits)
			}
			out = append(out, fmt.Sprintf("%s x%s %s", p.Name(), c.Code, kx))
		}
	}
	return out
}

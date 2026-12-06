// Command probecheck scans a lab server with the probe engine and compares the result with a testssl.sh
// report of the same server: the model rebuilt from it (protocols, cipher suites per protocol in order,
// their key exchange, the cipher order), the fs section, and the certificate findings of serverDefaults.
// Only for servers you run yourself.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/chieftools/testssl.go/internal/fs"
	"github.com/chieftools/testssl.go/internal/model"
	"github.com/chieftools/testssl.go/internal/oracle"
	"github.com/chieftools/testssl.go/internal/probe"
	"github.com/chieftools/testssl.go/internal/report"
	"github.com/chieftools/testssl.go/internal/serverdefaults"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:44331", "server address")
	sni := flag.String("sni", "localhost", "server name to send")
	rep := flag.String("report", "", "testssl.sh JSON report of the same server to compare with")
	flag.Parse()

	d := probe.NewDialer()
	d.Timeout = 5 * time.Second
	sc := &probe.Scan{D: d, Target: probe.Target{Addr: *addr, SNI: *sni}}
	s := &model.Server{}
	start := time.Now()
	if err := sc.Ciphers(context.Background(), s); err != nil {
		log.Fatal(err)
	}
	cipherConns := d.Conns()
	if err := sc.FS(context.Background(), s); err != nil {
		log.Fatal(err)
	}
	fsConns := d.Conns() - cipherConns
	s.Hostname = *sni
	if err := sc.Certs(context.Background(), s); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("testssl.go: %d connections (%d protocols and ciphers, %d run_fs, %d certificates), %v\n",
		d.Conns(), cipherConns, fsConns, d.Conns()-cipherConns-fsConns, time.Since(start).Round(time.Millisecond))
	if *rep == "" {
		fmt.Print(strings.Join(append(describe(s), findings(fs.Findings(s))...), "\n"), "\n")
		return
	}
	r, err := report.ReadFile(*rep)
	if err != nil {
		log.Fatal(err)
	}
	sr := &r.Results[0]
	// compare the sections the report has: protocols and server preferences (-p -P), forward secrecy (-f)
	var got, want []string
	if len(sr.Sections["protocols"]) > 0 {
		got, want = describe(s), describe(oracle.FromScanResult(sr))
	}
	if len(sr.Sections["fs"]) > 0 {
		got = append(got, findings(fs.Findings(s))...)
		want = append(want, findings(sr.Sections["fs"])...)
	}
	if len(sr.Sections["serverDefaults"]) > 0 {
		// what other probes measure comes from the report for now
		o := oracle.FromScanResult(sr)
		s.Service, s.ClientAuth, s.ScanTime = o.Service, o.ClientAuth, o.ScanTime
		got = append(got, findings(certFindings(serverdefaults.Findings(s, serverdefaults.DefaultOptions())))...)
		want = append(want, findings(certFindings(sr.Sections["serverDefaults"]))...)
		if s.SessionTicket {
			// the lifetime of a TLS 1.3 session ticket from the certificate handshakes
			got = append(got, fmt.Sprintf("ticket lifetime %d", s.TicketLifetime))
			want = append(want, fmt.Sprintf("ticket lifetime %d", o.TicketLifetime))
		}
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

// certFindings leaves out the serverDefaults findings of probes still to come (extensions, resumption,
// client authentication, ...).
func certFindings(fs []report.Finding) []report.Finding {
	var out []report.Finding
	for _, f := range fs {
		switch strings.Fields(f.ID)[0] {
		case "TLS_extensions", "TLS_misses_extension_23", "TLS_session_ticket", "SSL_sessionID_support",
			"sessionresumption_ticket", "sessionresumption_ID", "early_data", "TLS_timestamp",
			"certificate_compression", "cert_compression", "clientAuth", "clientAuth_CA_list":
			continue
		}
		out = append(out, f)
	}
	return out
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
		if order == model.OrderClient {
			// the order testssl.sh lists for a client-chosen order is its own, not the server's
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

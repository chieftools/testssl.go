// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

// Package htmlreport renders a report as testssl.sh's --htmlfile does: its screen output in HTML, colors
// included. The page is built from the JSON findings alone, so it shows exactly what the report says.
package htmlreport

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/chieftools/testssl.go/internal/report"
	"github.com/chieftools/testssl.go/upstream"
)

// Options say whose page it is.
type Options struct {
	// AsTestsslSh renders the banner as testssl.sh's, for comparing pages; otherwise it names testssl.go
	// (Version) and the testssl.sh version it is based on.
	AsTestsslSh bool
	// Version is testssl.go's version, shown in the banner.
	Version string
	// Ciphers is OPENSSL_NR_CIPHERS of the OpenSSL build, shown in the banner.
	Ciphers int
}

// Render writes the page of a report with one scan result.
func Render(w io.Writer, r *report.Report, o Options) error {
	if len(r.Results) > 1 {
		return fmt.Errorf("htmlreport: %d scan results, want at most 1", len(r.Results))
	}
	p := &page{}
	p.header(r, o)
	var sr *report.ScanResult
	if len(r.Results) == 1 {
		sr = &r.Results[0]
		p.target(r, sr)
		for _, name := range report.Sections {
			fs, ok := sr.Sections[name]
			if !ok {
				continue
			}
			if f := sections[name]; f != nil {
				f(p, sr, fs)
			} else {
				p.generic(name, fs)
			}
		}
	}
	// a scan that stopped: fatal()'s message; testssl.sh exits then, without the Done lines
	interrupted := false
	for _, f := range r.Loose {
		if f.ID == "scanProblem" && f.Severity == "FATAL" {
			p.ln()
			p.magenta("Fatal error: " + f.Finding)
			p.ln()
			interrupted = true
		}
	}
	if sr != nil && !interrupted {
		p.footer(r, sr)
	}
	p.raw("\n</pre>\n</body>\n</html>\n")
	_, err := io.WriteString(w, p.b.String())
	return err
}

// sections renders each section from its findings.
var sections = map[string]func(p *page, sr *report.ScanResult, fs []report.Finding){}

// generic shows a section as ID and finding, for sections without their own rendering.
func (p *page) generic(name string, fs []report.Finding) {
	if len(fs) == 0 {
		return
	}
	p.headline(" " + name + " ")
	p.ln()
	p.ln()
	for _, f := range fs {
		p.bold(" " + pad(f.ID, 29))
		p.severity(f.Severity, f.Finding)
		p.ln()
	}
	p.ln()
}

func (p *page) header(r *report.Report, o Options) {
	name, comment := "testssl.sh", "<!-- This file was created with testssl.sh. https://testssl.sh -->\n"
	if !o.AsTestsslSh {
		name = "testssl.go"
		comment = "<!-- This file was created with testssl.go " + reserved(o.Version) + ", based on testssl.sh " +
			upstream.Version + " " + upstream.ShortCommit() + ". https://github.com/chieftools/testssl.go -->\n"
	}
	p.raw("<?xml version=\"1.0\" encoding=\"UTF-8\" ?>\n" +
		"<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Strict//EN\" \"http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd\">\n" +
		comment +
		"<html xmlns=\"http://www.w3.org/1999/xhtml\">\n<head>\n" +
		"<meta http-equiv=\"Content-Type\" content=\"application/xhtml+xml; charset=UTF-8\" />\n" +
		"<title>" + name + "</title>\n</head>\n<body>\n<pre>\n")

	// initialize_engine's outln: when the OpenSSL has no GOST engine at all, as 3.x; the bundled 1.0.2 has one
	// that fails its test, which prints nothing.
	for _, f := range r.ClientProblems {
		if f.ID == "engine_problem" && !strings.HasPrefix(r.OpenSSL, "OpenSSL 1.0.2") {
			p.ln()
		}
	}

	// mybanner
	const line = "#####################################################################"
	p.boldln("\n" + line)
	p.out("  ")
	if o.AsTestsslSh {
		p.bold("testssl.sh")
		p.out(" version ")
		p.bold(upstream.Version)
		p.out(" from ")
		p.boldURL("https://testssl.sh/dev/")
		p.ln()
	} else {
		p.bold("testssl.go")
		p.out(" version ")
		p.bold(o.Version)
		p.out(" from ")
		p.boldURL("https://github.com/chieftools/testssl.go")
		p.ln()
		p.out("  based on ")
		p.bold("testssl.sh")
		p.out(" version ")
		p.bold(upstream.Version)
		p.out(" (")
		p.litegrey(upstream.ShortCommit())
		p.out(") from ")
		p.boldURL("https://testssl.sh/dev/")
		p.ln()
	}
	p.boldln("\n  This program is free software. Distribution and modification under\n" +
		"  GPLv2 permitted. USAGE w/o ANY WARRANTY. USE IT AT YOUR OWN RISK!")
	p.out("\n  Please file bugs @ ")
	if o.AsTestsslSh {
		p.boldURL("https://testssl.sh/bugs/")
	} else {
		p.boldURL("https://github.com/chieftools/testssl.go/issues")
	}
	p.ln()
	p.bold(line)
	p.out("\n\n")

	// "OpenSSL 1.0.2-bad from Fri Mar 28 16:54:51 2025": name and version, then the build date without the
	// clock and the day of the week
	ossl, built, _ := strings.Cut(r.OpenSSL, " from ")
	f := strings.Fields(built)
	if len(f) == 5 {
		built = f[1] + " " + f[2] + " " + f[4]
	}
	p.out("  Using ")
	p.italic(ossl + " (" + built + ")")
	p.outln("  [~" + strconv.Itoa(o.Ciphers) + " ciphers]")
	p.outln("  on " + r.At)
	p.ln()
}

// correctSpaces is CORRECT_SPACES: for an IPv6 address, as many spaces as its bracketed form is longer than
// 17 characters (bash's {1..n} counts 2-n for n < 1).
func correctSpaces(nodeIP string) string {
	if !strings.Contains(nodeIP, ":") {
		return ""
	}
	n := len(nodeIP) - 17
	if n < 1 {
		n = 2 - n
	}
	return strings.Repeat(" ", n)
}

func when(unix string, plus int64) time.Time {
	t, _ := strconv.ParseInt(unix, 10, 64)
	return time.Unix(t+plus, 0).UTC()
}

const dashes = "-----------------------------------------------------" // draw_line "-" $((TERM_WIDTH * 2 / 3))

// target is the part of the page before the first section: the address line, the date banner,
// display_rdns_etc, dns_https_rr and the service.
func (p *page) target(r *report.Report, sr *report.ScanResult) {
	ip := strings.Trim(sr.IP, "[]")
	v := "IPv4"
	if strings.Contains(ip, ":") {
		v = "IPv6"
	}
	p.bold("Testing all " + v + " addresses (port " + sr.Port + "): ")
	p.outln(ip)
	p.outln(dashes)
	start := when(r.StartTime, 0)
	p.reverse(" Start " + start.Format("2006-01-02 15:04:05") + " (UTC offset: +0000)        -->> " + sr.IP + ":" +
		sr.Port + " (" + sr.TargetHost + ") <<--")
	p.out("\n\n")

	cs := correctSpaces(sr.IP)
	if v == "IPv6" {
		p.bold(" AAAA record via:")
		p.outln("       " + cs + " supplied IP \"" + ip + "\"")
	} else {
		p.bold(" A record via:")
		p.outln("          " + cs + " supplied IP \"" + ip + "\"")
	}
	p.bold(" rDNS ")
	p.out(pad("("+ip+"):", 19))
	p.outln(sr.RDNS)
	for _, f := range r.Loose {
		if f.ID == "DNS_HTTPS_rrecord" && f.Finding == "check skipped as instructed" {
			p.bold(" DNS HTTPS RR")
			p.out(" (expt.):   ")
			p.out("(instructed to minimize/skip DNS queries)")
		}
	}

	// service_detection
	switch s := sr.Service; {
	case s == "HTTP" || s == "SMTP" || s == "POP" || s == "IMAP" || s == "FTP" || s == "XMPP" || s == "NNTP" ||
		s == "MongoDB" || s == "LDAP":
		p.bold(" Service detected")
		p.outln(":      " + cs + " " + s)
	case strings.HasSuffix(s, ", thus skipping HTTP specific checks"):
		p.bold(" Service detected")
		p.out(":     " + cs + " " + s)
	default:
		p.bold(" Service detected:")
		p.out("      " + cs)
		switch {
		case strings.HasPrefix(s, "certificate-based authentication"):
			p.outln(" certificate-based authentication without providing client certificate and private key => skipping all HTTP checks")
		case s == "Couldn't determine service -- ASSUME_HTTP set":
			p.out(" Couldn't determine what's running on port " + sr.Port)
			p.outln(" -- ASSUME_HTTP set though")
		default:
			p.out(" Couldn't determine what's running on port " + sr.Port)
			p.outln(", assuming no HTTP service => skipping all HTTP checks")
		}
	}
}

func (p *page) footer(r *report.Report, sr *report.ScanResult) {
	took, _ := r.ScanTime.Int64()
	p.ln()
	if r.ScanTime != "" {
		end := when(r.StartTime, took)
		p.reverse(fmt.Sprintf(" Done %s (UTC offset: +0000) [%4ds] -->> %s:%s (%s) <<--", end.Format("2006-01-02 15:04:05"),
			took, sr.IP, sr.Port, sr.TargetHost))
		p.out("\n\n")
	}
	p.outln(dashes)
	p.bold("Done testing now all IP addresses (on port " + sr.Port + "): ")
	p.outln(strings.Trim(sr.IP, "[]"))
}

func init() {
	// pre_128cipher's "No 128 cipher limit bug" is JSON only; grease and cipherTests are empty unless their
	// options are given, which Cert Chief does not.
	none := func(*page, *report.ScanResult, []report.Finding) {}
	sections["pretest"] = none
	sections["grease"] = none
	sections["cipherTests"] = none
}

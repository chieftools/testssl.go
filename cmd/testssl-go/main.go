// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

// Command testssl-go scans a server the way testssl.sh 3.3dev's default run does and writes the same JSON
// report (--jsonfile-pretty). It takes the options Cert Chief passes to testssl.sh:
//
//	testssl-go --jsonfile-pretty out.json --htmlfile out.html --overwrite --assume-http \
//	    --openssl-timeout 20 --user-agent UA --nodns none --hints --ip 192.0.2.1 example.com:443
//
// with DAYS2WARN1 and DAYS2WARN2 from the environment. --openssl-build chooses the OpenSSL whose behaviour
// to reproduce (1.0.2-bad, as in production, or 3.5.9). Other testssl.sh options are refused, so nothing
// silently scans differently.
//
// Exit status: 0 for a complete report, 1 for a scan testssl-go can't do like testssl.sh yet (the report then
// ends as "Scan interrupted"), 2 for a usage error.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/chieftools/testssl.go/internal/headers"
	"github.com/chieftools/testssl.go/internal/ossl"
	"github.com/chieftools/testssl.go/internal/probe"
	"github.com/chieftools/testssl.go/internal/report"
	"github.com/chieftools/testssl.go/internal/scan"
	"github.com/chieftools/testssl.go/internal/serverdefaults"
	"github.com/chieftools/testssl.go/upstream"
)

// options are the command line.
type options struct {
	jsonFile, htmlFile string
	overwrite          bool
	assumeHTTP         bool
	hints              bool
	timeout            time.Duration
	userAgent          string
	nodns              string
	ip                 string
	ipv6, ipv4         bool
	build              *ossl.Build
	uri                string
	args               []string
}

func main() {
	o, err := parseArgs(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "testssl-go:", err)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, o, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "testssl-go:", err)
		os.Exit(1)
	}
}

func parseArgs(args []string) (*options, error) {
	o := &options{args: args}
	fl := flag.NewFlagSet("testssl-go", flag.ContinueOnError)
	fl.SetOutput(io.Discard)
	fl.StringVar(&o.jsonFile, "jsonfile-pretty", "", "write the JSON report to this file")
	fl.StringVar(&o.htmlFile, "htmlfile", "", "write an HTML rendering of the report to this file")
	fl.BoolVar(&o.overwrite, "overwrite", false, "overwrite existing report files")
	fl.BoolVar(&o.assumeHTTP, "assume-http", false, "run the HTTP checks when the service can't be determined")
	fl.BoolVar(&o.hints, "hints", false, "accepted: testssl.sh's default run has no findings with hints")
	openssl := fl.Int("openssl-timeout", 0, "seconds a connection may take (the larger of the timeouts counts)")
	socket := fl.Int("socket-timeout", 0, "seconds a connection may take")
	connect := fl.Int("connect-timeout", 0, "seconds a connection may take")
	fl.StringVar(&o.userAgent, "user-agent", probe.DefaultUserAgent, "user agent of the HTTP request")
	fl.StringVar(&o.nodns, "nodns", "", `"none": no DNS queries (the only mode supported)`)
	fl.StringVar(&o.ip, "ip", "", "IP address to scan")
	fl.BoolVar(&o.ipv6, "6", false, "the address is IPv6")
	fl.BoolVar(&o.ipv4, "4", false, "the address is IPv4")
	build := fl.String("openssl-build", ossl.Default.Name, "OpenSSL whose behaviour to reproduce: 1.0.2-bad or 3.5.9")
	if err := fl.Parse(args); err != nil {
		return nil, err
	}
	if fl.NArg() != 1 {
		return nil, fmt.Errorf("want one URI after the options, got %d", fl.NArg())
	}
	o.uri = fl.Arg(0)
	if o.build = ossl.ByName(*build); o.build == nil {
		return nil, fmt.Errorf("unknown --openssl-build %q", *build)
	}
	if o.nodns != "none" {
		return nil, errors.New("only --nodns none is supported: testssl-go makes no DNS queries")
	}
	if o.ip == "" {
		return nil, errors.New("--ip is required: testssl-go makes no DNS queries")
	}
	o.ip = strings.Trim(o.ip, "[]")
	addr := net.ParseIP(o.ip)
	if addr == nil {
		return nil, fmt.Errorf("--ip %q is not an IP address", o.ip)
	}
	if o.ipv6 && addr.To4() != nil || o.ipv4 && addr.To4() == nil {
		return nil, fmt.Errorf("--ip %s doesn't match -4 or -6", o.ip)
	}
	o.timeout = time.Duration(max(*openssl, *socket, *connect)) * time.Second
	return o, nil
}

// target splits the URI the way parse_hn_port does: host, port (443 by default) and path ("/").
func target(uri string) (host, port, path string, err error) {
	if !strings.Contains(uri, "://") {
		uri = "https://" + uri
	}
	u, err := url.Parse(uri)
	if err != nil {
		return "", "", "", err
	}
	if u.Scheme != "https" {
		return "", "", "", fmt.Errorf("URI scheme %q: only https is supported", u.Scheme)
	}
	host, port, path = u.Hostname(), u.Port(), u.RequestURI() // URL_PATH keeps the query
	if port == "" {
		port = "443"
	}
	if path == "" {
		path = "/"
	}
	if host == "" {
		return "", "", "", fmt.Errorf("no host name in %q", uri)
	}
	return host, port, path, nil
}

// createReport opens a report file the way testssl.sh does: an existing non-empty file needs --overwrite.
func createReport(path string, overwrite bool) (*os.File, error) {
	if st, err := os.Stat(path); err == nil && st.Size() > 0 && !overwrite {
		return nil, fmt.Errorf("non-empty %q exists, use --overwrite", path)
	}
	return os.Create(path)
}

// sink writes the report and keeps it for the HTML rendering. The scan result is opened with its first
// section, so a report always stays valid JSON: testssl.sh writes the service finding with the opening.
type sink struct {
	w      *report.Writer
	result report.ScanResult
	begun  bool
	out    io.Writer
}

func (k *sink) Service(finding string) {
	k.result.Service = finding
	fmt.Fprintf(k.out, " Service detected: %s\n", finding)
}

func (k *sink) Section(name string, fs []report.Finding) {
	if !k.begun {
		k.w.Begin(k.result)
		k.begun = true
	}
	k.result.Sections[name] = fs
	k.w.Section(name, fs)
	fmt.Fprintf(k.out, " %s: %d findings\n", name, len(fs))
}

func run(ctx context.Context, o *options, stdout io.Writer) error {
	host, port, path, err := target(o.uri)
	if err != nil {
		return err
	}
	opt := serverdefaults.DefaultOptions()
	for name, p := range map[string]*int{"DAYS2WARN1": &opt.DaysWarn1, "DAYS2WARN2": &opt.DaysWarn2} {
		if v := os.Getenv(name); v != "" {
			if *p, err = strconv.Atoi(v); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
		}
	}

	var out io.Writer = io.Discard
	if o.jsonFile != "" {
		f, err := createReport(o.jsonFile, o.overwrite)
		if err != nil {
			return err
		}
		defer f.Close()
		out = f
	}
	var html *os.File
	var jsonCopy bytes.Buffer
	if o.htmlFile != "" {
		if html, err = createReport(o.htmlFile, o.overwrite); err != nil {
			return err
		}
		defer html.Close()
		out = io.MultiWriter(out, &jsonCopy)
	}

	start := time.Now()
	hostname, _ := os.Hostname()
	nodeIP := o.ip
	if strings.Contains(nodeIP, ":") {
		nodeIP = "[" + nodeIP + "]"
	}
	w := report.NewWriter(out)
	w.ClientProblem(1, report.Finding{ID: "engine_problem", Severity: "WARN",
		Finding: "No engine or GOST support via engine with your " + o.build.Path})
	w.Header(report.Header{
		Invocation: filepath.Base(os.Args[0]) + " " + strings.Join(o.args, " "),
		At:         hostname + ":" + o.build.Path,
		Version:    upstream.ReportVersion(version()),
		OpenSSL:    o.build.Version,
		StartTime:  strconv.FormatInt(start.Unix(), 10),
	})
	w.Loose(report.Finding{ID: "DNS_HTTPS_rrecord", Severity: "INFO", Finding: "check skipped as instructed"})
	k := &sink{w: w, out: stdout, result: report.ScanResult{TargetHost: host, IP: nodeIP, Port: port,
		RDNS: "(instructed to skip DNS queries)", Sections: map[string][]report.Finding{}}}

	fmt.Fprintf(stdout, " Start %s -->> %s:%s (%s) <<--\n", start.Format("2006-01-02 15:04:05"), nodeIP, port, host)
	d := probe.NewDialer()
	if o.timeout > 0 {
		d.Timeout = o.timeout
	}
	_, scanErr := scan.Run(ctx, d, scan.Options{
		Addr: net.JoinHostPort(o.ip, port), Host: host, OpenSSL: o.build,
		HTTP:     probe.HTTPOptions{Path: path, Host: host, UserAgent: o.userAgent},
		Headers:  headers.Options{AssumeHTTP: o.assumeHTTP},
		Defaults: opt, Now: start,
		Progress: func(step string) { fmt.Fprintf(stdout, " Testing %s\n", step) },
	}, k)
	// SCAN_TIME is the difference of the two `date +%s`
	took := time.Now().Unix() - start.Unix()
	if scanErr != nil {
		// fatal(): a scanProblem finding, then cleanup's "Scan interrupted"
		w.Finding(report.Finding{ID: "scanProblem", Severity: "FATAL", Finding: scanErr.Error()})
		w.End("")
	} else {
		w.End(strconv.FormatInt(took, 10))
	}
	if err := w.Err(); err != nil {
		return err
	}
	if html != nil {
		if err := writeHTML(html, jsonCopy.Bytes(), o.build); err != nil {
			return err
		}
	}
	if scanErr != nil {
		return scanErr
	}
	fmt.Fprintf(stdout, " Done %s [%4ds] -->> %s:%s (%s) <<--\n", time.Now().Format("2006-01-02 15:04:05"),
		took, nodeIP, port, host)
	return nil
}

// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

// Package scan runs a whole scan of one server: the probes in the order their facts are needed, and each
// section of the report as soon as everything it shows is measured.
package scan

import (
	"context"
	"fmt"
	"strings"
	"time"

	"go.chief.tools/testssl.go/internal/cipherlists"
	"go.chief.tools/testssl.go/internal/clientsim"
	"go.chief.tools/testssl.go/internal/fs"
	"go.chief.tools/testssl.go/internal/headers"
	"go.chief.tools/testssl.go/internal/model"
	"go.chief.tools/testssl.go/internal/ossl"
	"go.chief.tools/testssl.go/internal/preferences"
	"go.chief.tools/testssl.go/internal/probe"
	"go.chief.tools/testssl.go/internal/protocols"
	"go.chief.tools/testssl.go/internal/rating"
	"go.chief.tools/testssl.go/internal/report"
	"go.chief.tools/testssl.go/internal/serverdefaults"
	"go.chief.tools/testssl.go/internal/vulns"
)

// Options say what to scan and how, from the command line.
type Options struct {
	// Addr is "ip:port" (IPv6 in brackets), Host the URI's host name: testssl.sh's NODE, sent as the server
	// name and in the Host header, and what certificates are matched against.
	Addr, Host string
	// URI is the target as given on the command line, Host when empty.
	URI string
	// OpenSSL is the build whose behaviour to reproduce, nil for ossl.Default.
	OpenSSL *ossl.Build
	// HTTP are the request's path and user agent.
	HTTP probe.HTTPOptions
	// Headers are the options of the HTTP checks (--assume-http).
	Headers headers.Options
	// Defaults are the certificate expiry warnings (DAYS2WARN1, DAYS2WARN2).
	Defaults serverdefaults.Options
	// Now is the scan's start, for certificate expiry; zero for the current time.
	Now time.Time
	// Progress, if set, is called before each step with its name.
	Progress func(step string)
}

// Sink receives the report as the scan goes: the service once it's known, then each section in report order.
type Sink interface {
	Service(finding string)
	Section(name string, fs []report.Finding)
}

// Run scans the server with the dialer's connections. A probe that can't make the handshake testssl.sh
// would make yet ends the scan with an error that wraps probe.ErrHTTPUnsupported or
// probe.ErrProbeUnsupported: the report would differ from testssl.sh's.
func Run(ctx context.Context, d *probe.Dialer, o Options, out Sink) (*model.Server, error) {
	sc := &probe.Scan{D: d, Target: probe.Target{Addr: o.Addr, SNI: o.Host}, OpenSSL: o.OpenSSL}
	s := &model.Server{Hostname: o.Host, URI: o.URI, ScanTime: o.Now, OpenSSL: o.OpenSSL.Or()}
	if s.URI == "" {
		s.URI = o.Host
	}
	if s.ScanTime.IsZero() {
		s.ScanTime = time.Now()
	}
	if o.HTTP.Host == "" {
		o.HTTP.Host = o.Host
	}
	step := func(name string, f func() error) error {
		if o.Progress != nil {
			o.Progress(name)
		}
		if err := f(); err != nil {
			if strings.HasPrefix(err.Error(), name+":") {
				return err
			}
			return fmt.Errorf("%s: %w", name, err)
		}
		return nil
	}

	// Everything up to the service finding, which testssl.sh writes before the first section: the HTTP
	// request needs to know whether the server requires a client certificate, which the server defaults
	// find out, and those need the cipher suites.
	for _, st := range []struct {
		name string
		f    func() error
	}{
		{"cipher suites", func() error { return sc.Ciphers(ctx, s) }},
		{"protocols", func() error { return sc.Protocols(ctx, s) }},
		{"forward secrecy", func() error { return sc.FS(ctx, s) }},
		{"certificates", func() error { return sc.Certs(ctx, s) }},
		{"server defaults", func() error { return sc.Defaults(ctx, s) }},
		{"HTTP request", func() error { return sc.HTTP(ctx, s, o.HTTP) }},
	} {
		if err := step(st.name, st.f); err != nil {
			return s, err
		}
	}
	headers.Facts(s, o.Headers)
	service, _ := headers.ServiceFinding(s, o.Headers)
	out.Service(service.Finding)
	if err := step("QUIC", func() error { return sc.QUIC(ctx, s) }); err != nil {
		return s, err
	}

	out.Section("pretest", protocols.Pretest(s))
	out.Section("protocols", protocols.Findings(s))
	out.Section("grease", nil) // run_grease isn't part of the default run
	out.Section("ciphers", cipherlists.Findings(s))
	out.Section("serverPreferences", preferences.Findings(s))
	out.Section("fs", fs.Findings(s))
	out.Section("serverDefaults", serverdefaults.Findings(s, o.Defaults))
	out.Section("headerResponse", headers.Findings(s, o.Headers))

	if err := step("vulnerabilities", func() error { return sc.Vulns(ctx, s, o.HTTP) }); err != nil {
		return s, err
	}
	vs := vulns.Findings(s)
	rating.Facts(s, vs)
	out.Section("vulnerabilities", vs)
	out.Section("cipherTests", nil) // run_cipher_per_proto (-E) isn't part of the default run

	if err := step("client simulation", func() error { _, err := sc.ClientSim(ctx, s); return err }); err != nil {
		return s, err
	}
	out.Section("browserSimulations", clientsim.Findings(s))
	out.Section("rating", rating.Rate(s))
	return s, nil
}

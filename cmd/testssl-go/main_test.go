// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package main

import (
	"strings"
	"testing"
	"time"
)

// certChief are the options Cert Chief passes to testssl.sh, for an IPv6 address.
var certChief = []string{"--jsonfile-pretty", "/output/testssl.json", "--htmlfile", "/output/testssl.html", "--overwrite",
	"--assume-http", "--openssl-timeout", "20", "--user-agent", "CertChiefBot/1.0", "--nodns", "none", "--hints",
	"--ip", "[2001:db8::1]", "-6", "example.com:443"}

func TestParseArgs(t *testing.T) {
	o, err := parseArgs(certChief)
	if err != nil {
		t.Fatal(err)
	}
	if o.ip != "2001:db8::1" || !o.ipv6 || o.timeout != 20*time.Second || o.userAgent != "CertChiefBot/1.0" ||
		o.uri != "example.com:443" || !o.overwrite || !o.assumeHTTP || o.build.Name != "1.0.2-bad" {
		t.Errorf("%+v", o)
	}
	for _, bad := range [][]string{
		{"--nodns", "none", "--ip", "192.0.2.1"},                                  // no URI
		{"--ip", "192.0.2.1", "example.com"},                                      // DNS
		{"--nodns", "none", "example.com"},                                        // no --ip
		{"--nodns", "none", "--ip", "192.0.2.1", "-6", "example.com"},             // -6 with IPv4
		{"--nodns", "none", "--ip", "192.0.2.1", "--wide", "example.com"},         // unsupported option
		{"--nodns", "none", "--ip", "192.0.2.1", "--openssl-build", "3.0", "x.y"}, // unknown build
	} {
		if _, err := parseArgs(bad); err == nil {
			t.Errorf("%s: no error", strings.Join(bad, " "))
		}
	}
}

func TestTarget(t *testing.T) {
	for uri, want := range map[string][3]string{
		"example.com:443":                {"example.com", "443", "/"},
		"example.com":                    {"example.com", "443", "/"},
		"https://example.com:8443/a/b?c": {"example.com", "8443", "/a/b?c"},
		"https://lab.test:44331/":        {"lab.test", "44331", "/"},
	} {
		h, p, path, err := target(uri)
		if err != nil || [3]string{h, p, path} != want {
			t.Errorf("target(%q) = %q %q %q %v, want %v", uri, h, p, path, err, want)
		}
	}
	if _, _, _, err := target("http://example.com/"); err == nil {
		t.Error("http accepted")
	}
}

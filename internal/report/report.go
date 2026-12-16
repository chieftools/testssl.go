// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

// Package report reads and writes the JSON report of testssl.sh (`--jsonfile-pretty`).
//
// This format is the contract of testssl.go: consumers like Cert Chief read the finding IDs, severities and
// texts, so testssl.go has to produce the same report as testssl.sh 3.3dev for the same server.
package report

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
)

// Finding is one entry of a section of the report.
type Finding struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	CVE      string `json:"cve,omitempty"`
	CWE      string `json:"cwe,omitempty"`
	Finding  string `json:"finding"`
	Hint     string `json:"hint,omitempty"`
}

// Sections lists the sections of a scan result in the order testssl.sh writes them.
var Sections = []string{
	"pretest", "protocols", "grease", "ciphers", "serverPreferences", "fs", "serverDefaults",
	"headerResponse", "vulnerabilities", "cipherTests", "browserSimulations", "rating",
}

// ScanResult holds the findings for one IP address.
type ScanResult struct {
	TargetHost string
	IP         string
	Port       string
	RDNS       string
	Service    string
	// StartTime is the report's startTime (Unix seconds), copied to each result: the time the run began.
	StartTime string
	// OpenSSL is the report's "openssl", copied to each result: the OpenSSL testssl.sh ran with.
	OpenSSL  string
	Sections map[string][]Finding
}

// Report is a whole report file.
type Report struct {
	Invocation string
	At         string
	// Version is testssl.sh's version, trimmed; RawVersion as written ("3.3dev ", with the empty git revision).
	Version    string
	RawVersion string
	OpenSSL    string
	StartTime  string
	// ScanTime is the duration in seconds, empty for a scan that was interrupted ("Scan interrupted").
	ScanTime json.Number
	Results  []ScanResult
	// Loose findings that are not tied to an IP address, like DNS_HTTPS_rrecord.
	Loose []Finding
	// ClientProblems are the "clientProblem1", "clientProblem2", ... warnings before the banner, like
	// engine_problem.
	ClientProblems []Finding
}

// Decode parses a report, which may be gzip or zlib compressed (the way Cert Chief stores them).
func Decode(b []byte) (*Report, error) {
	switch {
	case bytes.HasPrefix(b, []byte{0x1f, 0x8b}):
		r, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			return nil, err
		}
		if b, err = io.ReadAll(r); err != nil {
			return nil, err
		}
	case bytes.HasPrefix(b, []byte{0x78}):
		r, err := zlib.NewReader(bytes.NewReader(b))
		if err != nil {
			return nil, err
		}
		if b, err = io.ReadAll(r); err != nil {
			return nil, err
		}
	}

	var problems map[string]json.RawMessage
	if err := json.Unmarshal(b, &problems); err != nil {
		return nil, err
	}
	var raw struct {
		Invocation string            `json:"Invocation"`
		At         string            `json:"at"`
		Version    string            `json:"version"`
		OpenSSL    string            `json:"openssl"`
		StartTime  string            `json:"startTime"`
		ScanTime   json.RawMessage   `json:"scanTime"`
		ScanResult []json.RawMessage `json:"scanResult"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}

	rep := &Report{
		Invocation: raw.Invocation, At: raw.At, Version: strings.TrimSpace(raw.Version), RawVersion: raw.Version,
		OpenSSL: raw.OpenSSL, StartTime: raw.StartTime,
	}
	if len(raw.ScanTime) > 0 && raw.ScanTime[0] != '"' {
		rep.ScanTime = json.Number(raw.ScanTime)
	}
	for i := 1; ; i++ {
		msg, ok := problems[fmt.Sprintf("clientProblem%d", i)]
		if !ok {
			break
		}
		var list []Finding
		if err := json.Unmarshal(msg, &list); err != nil {
			return nil, fmt.Errorf("clientProblem%d: %w", i, err)
		}
		rep.ClientProblems = append(rep.ClientProblems, list...)
	}
	for _, msg := range raw.ScanResult {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(msg, &fields); err != nil {
			return nil, err
		}
		if _, ok := fields["ip"]; !ok {
			var f Finding
			if err := json.Unmarshal(msg, &f); err == nil {
				rep.Loose = append(rep.Loose, f)
			}
			continue
		}
		sr := ScanResult{StartTime: raw.StartTime, OpenSSL: raw.OpenSSL, Sections: map[string][]Finding{}}
		for key, val := range fields {
			var s string
			switch key {
			case "targetHost", "ip", "port", "rDNS", "service":
				if err := json.Unmarshal(val, &s); err != nil {
					return nil, fmt.Errorf("%s: %w", key, err)
				}
			}
			switch key {
			case "targetHost":
				sr.TargetHost = s
			case "ip":
				sr.IP = s
			case "port":
				sr.Port = s
			case "rDNS":
				sr.RDNS = s
			case "service":
				sr.Service = s
			default:
				var list []Finding
				if err := json.Unmarshal(val, &list); err != nil {
					return nil, fmt.Errorf("section %s: %w", key, err)
				}
				sr.Sections[key] = list
			}
		}
		rep.Results = append(rep.Results, sr)
	}
	return rep, nil
}

// ReadFile decodes a report from disk.
func ReadFile(path string) (*Report, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Decode(b)
}

// Get returns the first finding with the given ID in a section.
func (sr *ScanResult) Get(section, id string) (Finding, bool) {
	for _, f := range sr.Sections[section] {
		if f.ID == id {
			return f, true
		}
	}
	return Finding{}, false
}

// Find returns the first finding with the given ID in any section.
func (sr *ScanResult) Find(id string) (Finding, bool) {
	for _, s := range Sections {
		if f, ok := sr.Get(s, id); ok {
			return f, true
		}
	}
	return Finding{}, false
}

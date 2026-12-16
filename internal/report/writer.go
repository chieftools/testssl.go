// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package report

import (
	"bufio"
	"fmt"
	"io"
	"strings"
)

// Writer writes a report the way testssl.sh's `--jsonfile-pretty` does, byte for byte, as the scan goes:
// each call appends to the output and flushes it, so a reader following the file (like Cert Chief's
// streaming parser) sees a section as soon as the next one starts or the scan ends.
//
// The calls follow testssl.sh's order: ClientProblem, Header, Loose, Begin, Section for each section, End.
type Writer struct {
	w     *bufio.Writer
	err   error
	first bool // FIRST_FINDING: no comma before the next finding or scan result
	begun bool // a scan result is open
	open  bool // a section array is open
}

// Header is the part of the report before the scan results.
type Header struct {
	Invocation, At, Version, OpenSSL, StartTime string
}

// NewWriter starts a report on w.
func NewWriter(w io.Writer) *Writer {
	rw := &Writer{w: bufio.NewWriter(w), first: true}
	rw.put("{\n")
	rw.flush()
	return rw
}

// Err is the first write error.
func (w *Writer) Err() error { return w.err }

func (w *Writer) put(s string) {
	if w.err == nil {
		_, w.err = w.w.WriteString(s)
	}
}

func (w *Writer) flush() {
	if w.err == nil {
		w.err = w.w.Flush()
	}
}

// ClientProblem writes a warning about testssl.sh's own environment (fileout_insert_warning before the
// banner), like engine_problem, as the n-th "clientProblem" array (counted from 1).
func (w *Writer) ClientProblem(n int, f Finding) {
	w.put(fmt.Sprintf("          \"clientProblem%d\" : [\n", n))
	w.first = true
	w.finding(f)
	w.put("\n          ],\n")
	w.first = true
	w.flush()
}

// Header writes the banner, up to the opening of the scan results.
func (w *Writer) Header(h Header) {
	w.put("          \"Invocation\"  : \"" + h.Invocation + "\",\n" +
		"          \"at\"          : \"" + h.At + "\",\n" +
		"          \"version\"     : \"" + h.Version + "\",\n" +
		"          \"openssl\"     : \"" + h.OpenSSL + "\",\n" +
		"          \"startTime\"   : \"" + h.StartTime + "\",\n" +
		"          \"scanResult\"  : [\n")
	w.first = true
	w.flush()
}

// Loose writes a finding that isn't part of a scan result, like DNS_HTTPS_rrecord.
func (w *Writer) Loose(f Finding) {
	w.finding(f)
	w.flush()
}

// Begin opens the scan result of one IP address: the fields testssl.sh writes with the service finding.
func (w *Writer) Begin(sr ScanResult) {
	if !w.first {
		w.put(",")
	}
	w.put("          {\n" +
		"                    \"targetHost\"      : \"" + sr.TargetHost + "\",\n" +
		"                    \"ip\"              : \"" + sr.IP + "\",\n" +
		"                    \"port\"            : \"" + sr.Port + "\",\n" +
		"                    \"rDNS\"            : \"" + sr.RDNS + "\",\n" +
		"                    \"service\"         : \"" + sr.Service + "\",\n")
	w.first, w.begun = false, true
	w.flush()
}

// Finding appends a finding to the open section, or before any scan result a loose one: what testssl.sh's
// fileout does with a finding outside a check, like fatal()'s scanProblem.
func (w *Writer) Finding(f Finding) {
	if w.begun && !w.open && w.err == nil {
		w.err = fmt.Errorf("report: finding %s in a scan result without a section", f.ID)
	}
	w.finding(f)
	w.flush()
}

// sectionKeys are fileout_json_section's keys, padded to the same width.
var sectionKeys = map[string]string{
	"pretest": `"pretest"           `, "singleCipher": `"singleCipher"      `, "protocols": `"protocols"         `,
	"grease": `"grease"            `, "ciphers": `"ciphers"           `, "serverPreferences": `"serverPreferences" `,
	"fs": `"fs"                `, "serverDefaults": `"serverDefaults"    `, "headerResponse": `"headerResponse"    `,
	"vulnerabilities": `"vulnerabilities"   `, "cipherTests": `"cipherTests"       `,
	"browserSimulations": `"browserSimulations"`, "rating": `"rating"            `,
}

// Section writes a whole section of the open scan result. testssl.sh closes a section's array when the next
// one starts, so this writes the previous section's end too.
func (w *Writer) Section(name string, fs []Finding) {
	key, ok := sectionKeys[name]
	if !ok && w.err == nil {
		w.err = fmt.Errorf("report: unknown section %q", name)
	}
	if w.open {
		w.put("\n                    ],\n")
	}
	w.put("                    " + key + ": [\n")
	w.open, w.first = true, true
	for _, f := range fs {
		w.finding(f)
	}
	w.flush()
}

// End closes the scan result, if one was begun, and the report. scanTime is the duration in seconds, or ""
// for testssl.sh's "Scan interrupted".
func (w *Writer) End(scanTime string) {
	if w.open {
		w.put("\n                    ]")
		w.open = false
	}
	if w.begun {
		w.put("\n          }\n")
		w.begun = false
	} else if !w.first {
		w.put("\n")
	}
	if scanTime == "" {
		w.put("          ],\n                    \"scanTime\"  : \"Scan interrupted\"\n}\n")
	} else {
		w.put("          ],\n                    \"scanTime\"  : " + scanTime + "\n}\n")
	}
	w.flush()
}

// finding is fileout_json_finding for the pretty format.
func (w *Writer) finding(f Finding) {
	if w.first {
		w.put("                            {")
	} else {
		w.put(",{")
	}
	w.put("\n")
	w.param("id", "           ", f.ID, true)
	w.param("severity", "     ", f.Severity, true)
	w.param("cve", "          ", f.CVE, true)
	w.param("cwe", "          ", f.CWE, true)
	w.param("hint", "         ", f.Hint, true)
	w.param("finding", "      ", f.Finding, false)
	w.put("\n                           }")
	w.first = false
}

// param is fileout_json_print_parameter: empty values are left out, except the finding.
func (w *Writer) param(name, filler, value string, notLast bool) {
	if value == "" && name != "finding" {
		return
	}
	w.put("                                \"" + name + "\"" + filler + ": \"" + escape(value) + "\"")
	if notLast {
		w.put(",\n")
	}
}

// escape does what fileout_json_print_parameter does to a value: sanitize_fileout drops control characters
// other than LF (and the command substitution around it the trailing LFs), then backslashes, double quotes
// and LFs are escaped.
func escape(v string) string {
	if strings.ContainsFunc(v, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		v = strings.Map(func(r rune) rune {
			if r < 0x20 && r != '\n' {
				return -1
			}
			return r
		}, v)
		v = strings.TrimRight(v, "\n")
	}
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(v)
}

// Write writes a whole report of one scan result: what Writer's calls give for it.
func Write(out io.Writer, r *Report) error {
	if len(r.Results) != 1 {
		return fmt.Errorf("report: %d scan results, the writer handles one", len(r.Results))
	}
	w := NewWriter(out)
	for i, f := range r.ClientProblems {
		w.ClientProblem(i+1, f)
	}
	w.Header(Header{Invocation: r.Invocation, At: r.At, Version: r.RawVersion, OpenSSL: r.OpenSSL, StartTime: r.StartTime})
	for _, f := range r.Loose {
		w.Loose(f)
	}
	sr := &r.Results[0]
	w.Begin(*sr)
	for _, name := range Sections {
		if fs, ok := sr.Sections[name]; ok {
			w.Section(name, fs)
		}
	}
	w.End(r.ScanTime.String())
	return w.Err()
}

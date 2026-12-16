// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package report

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestWriteRoundTrip decodes testssl.sh reports and writes them again: the bytes have to be the same. The
// fixtures are full reports of lab servers with each OpenSSL build; $TESTSSL_LAB_REPORTS adds a directory
// tree of more.
func TestWriteRoundTrip(t *testing.T) {
	files, _ := filepath.Glob("testdata/*.json")
	if dir := os.Getenv("TESTSSL_LAB_REPORTS"); dir != "" {
		more, _ := filepath.Glob(filepath.Join(dir, "*", "*.json"))
		files = append(files, more...)
	}
	n := 0
	for _, file := range files {
		want, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		r, err := Decode(want)
		if err != nil || len(r.Results) != 1 || !bytes.HasPrefix(want, []byte("{\n")) {
			continue // not a pretty report of one scan result
		}
		var got bytes.Buffer
		if err := Write(&got, r); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		n++
		if !bytes.Equal(got.Bytes(), want) {
			i := 0
			for i < got.Len() && i < len(want) && got.Bytes()[i] == want[i] {
				i++
			}
			t.Errorf("%s: differs at byte %d:\ngot  %q\nwant %q", file, i, around(got.Bytes(), i), around(want, i))
		}
	}
	if n < 2 {
		t.Fatalf("only %d reports", n)
	}
	t.Logf("%d reports", n)
}

func around(b []byte, i int) string {
	lo, hi := max(i-60, 0), min(i+60, len(b))
	return string(b[lo:hi])
}

func TestEscape(t *testing.T) {
	for in, want := range map[string]string{
		`a "b" \c`:      `a \"b\" \\c`,
		"x\ny":          `x\ny`,
		"tab\there\n\n": "tabhere",
		"plain":         "plain",
	} {
		if got := escape(in); got != want {
			t.Errorf("escape(%q) = %q, want %q", in, got, want)
		}
	}
	if strings.Contains(escape("\x01"), "\x01") {
		t.Error("control character kept")
	}
}

// TestWriteInterrupted: a scan that ends with fatal()'s scanProblem, before or after the scan result was
// opened, still makes a report that parses.
func TestWriteInterrupted(t *testing.T) {
	problem := Finding{ID: "scanProblem", Severity: "FATAL", Finding: "handshake not supported"}
	for _, inResult := range []bool{false, true} {
		var b bytes.Buffer
		w := NewWriter(&b)
		w.ClientProblem(1, Finding{ID: "engine_problem", Severity: "WARN", Finding: "x"})
		w.Header(Header{Invocation: "testssl-go x", StartTime: "1"})
		w.Loose(Finding{ID: "DNS_HTTPS_rrecord", Severity: "INFO", Finding: "check skipped as instructed"})
		if inResult {
			w.Begin(ScanResult{TargetHost: "example.com", IP: "192.0.2.1", Port: "443", Service: "HTTP"})
			w.Section("pretest", []Finding{{ID: "pre_128cipher", Severity: "INFO", Finding: "No 128 cipher limit bug"}})
		}
		w.Finding(problem)
		w.End("")
		if err := w.Err(); err != nil {
			t.Fatal(err)
		}
		r, err := Decode(b.Bytes())
		if err != nil {
			t.Fatalf("in result %v: %v\n%s", inResult, err, b.String())
		}
		var got []Finding
		if inResult {
			got = r.Results[0].Sections["pretest"]
		} else {
			got = r.Loose
		}
		if len(got) != 2 || got[1] != problem {
			t.Errorf("in result %v: %+v", inResult, got)
		}
	}
}

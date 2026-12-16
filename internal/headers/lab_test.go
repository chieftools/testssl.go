// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package headers

import (
	"encoding/pem"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/chieftools/testssl.go/internal/model"
	"github.com/chieftools/testssl.go/internal/report"
)

// TestLab replays the answers of the lab's raw HTTPS server (docs/lab.md): testdata/lab/<case>.raw is what the
// server sent for the path /<case>, <case>.json the report of `testssl.sh -h --assume-http` for it. {{NOW}} in
// an answer was the server's current time, the server time testssl.sh reports (HTTP_headerTime). Its own time
// (NOW_TIME) is that plus the age minus the clock skew it reports. hang-*
// cases kept the connection open after the answer and silent-* ones never answered, so wait_kill killed
// the request after 5 s. The certificate is leaf-rsa.pem, sent with int.pem.
func TestLab(t *testing.T) {
	leaf, inter := pemFile(t, "testdata/lab/leaf-rsa.pem"), pemFile(t, "testdata/lab/int.pem")
	reports, _ := filepath.Glob("testdata/lab/*.json")
	if len(reports) < 50 {
		t.Fatalf("%d lab reports", len(reports))
	}
	for _, rep := range reports {
		name := strings.TrimSuffix(filepath.Base(rep), ".json")
		t.Run(name, func(t *testing.T) {
			r, err := report.ReadFile(rep)
			if err != nil {
				t.Fatal(err)
			}
			sr := &r.Results[0]
			want := sr.Sections["headerResponse"]
			raw, err := os.ReadFile(strings.TrimSuffix(rep, ".json") + ".raw")
			if err != nil {
				t.Fatal(err)
			}
			resp := &model.HTTPResponse{Path: "/" + name, Chain: [][]byte{leaf, inter}}
			var server, age, skew int64
			if f, ok := sr.Get("headerResponse", "HTTP_headerTime"); ok {
				server, _ = strconv.ParseInt(f.Finding, 10, 64)
			}
			if f, ok := sr.Get("headerResponse", "HTTP_headerAge"); ok {
				age, _ = strconv.ParseInt(strings.Fields(f.Finding)[0], 10, 64)
			}
			if f, ok := sr.Get("headerResponse", "HTTP_clock_skew"); ok {
				skew, _ = strconv.ParseInt(strings.TrimPrefix(strings.Fields(f.Finding)[0], "+"), 10, 64)
			}
			resp.Now = server + age - skew
			now := time.Unix(server, 0).UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT")
			resp.Raw = []byte(strings.ReplaceAll(string(raw), "{{NOW}}", now))
			if strings.HasPrefix(name, "hang-") || strings.HasPrefix(name, "silent-") {
				resp.Slept = 5
			}
			s := &model.Server{Hostname: "lab.test", HTTP: resp, Certs: []model.Cert{{DER: leaf}}}
			opt := Options{AssumeHTTP: true}
			if f, _ := ServiceFinding(s, opt); f.Finding != sr.Service {
				t.Errorf("service %q, want %q", f.Finding, sr.Service)
			}
			got := Findings(s, opt)
			for i := 0; i < len(got) || i < len(want); i++ {
				var g, w report.Finding
				if i < len(got) {
					g = got[i]
				}
				if i < len(want) {
					w = want[i]
				}
				if g.ID != w.ID || g.Severity != w.Severity || g.Finding != w.Finding || g.CWE != w.CWE {
					t.Errorf("finding %d\n got %s %s %q %s\nwant %s %s %q %s", i, g.ID, g.Severity, g.Finding, g.CWE, w.ID, w.Severity, w.Finding, w.CWE)
				}
			}
		})
	}
}

func pemFile(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := pem.Decode(b)
	if p == nil {
		t.Fatalf("%s: no PEM", name)
	}
	return p.Bytes
}

// TestReadIFSEquals pins `IFS='=' read name value` as bash 5 runs it in the image.
func TestReadIFSEquals(t *testing.T) {
	for in, want := range map[string][2]string{
		"x=y":     {"x", "y"},
		"x=y=":    {"x", "y"},
		"x=y==":   {"x", "y=="},
		"x=y=z=":  {"x", "y=z="},
		"x=":      {"x", ""},
		"x":       {"x", ""},
		`a\b=c\d`: {"ab", "cd"},
	} {
		if n, v := readIFSEquals(in); n != want[0] || v != want[1] {
			t.Errorf("%q: %q %q, want %q %q", in, n, v, want[0], want[1])
		}
	}
}

// TestParseDate pins GNU date -d as run in the image (LC_ALL=C TZ=GMT).
func TestParseDate(t *testing.T) {
	const ref = 1796633736 // Mon, 07 Dec 2026 08:55:36 GMT
	for in, want := range map[string]int64{
		"Mon, 07 Dec 2026 08:55:36 GMT":   ref,
		"Fri, 07 Dec 2026 08:55:36 GMT":   ref, // the weekday is ignored
		"07 Dec 2026 08:55:36 GMT":        ref,
		"Mon, 7 Dec 2026 8:55:36 GMT":     ref,
		"mon, 07 dec 2026 08:55:36 gmt":   ref,
		"Mon, 07 Dec 2026 08:55:36":       ref,
		"Mon, 07 Dec 2026 09:55:36 +0100": ref,
		"Mon, 07 Dec 2026 09:55:36 CET":   ref,
		"Mon, 07 Dec 2026 03:55:36 EST":   ref,
		"Monday, 07-Dec-26 08:55:36 GMT":  ref,
		"Mon Dec  7 08:55:36 2026":        ref,
	} {
		if got, ok := parseDate(in); !ok || got != want {
			t.Errorf("%q: %d %v, want %d", in, got, ok, want)
		}
	}
	for _, in := range []string{"", "yesterday-ish", "Mon, 07 Dec 2026 08:55:36 GMT Mon, 07 Dec 2026 08:55:36 GMT", "Mon, 32 Dec 2026 08:55:36 GMT"} {
		if got, ok := parseDate(in); ok {
			t.Errorf("%q: %d, want an error", in, got)
		}
	}
}

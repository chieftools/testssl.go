// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package scan

import (
	"context"
	"crypto/tls"
	"crypto/x509/pkix"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/chieftools/testssl.go/internal/headers"
	"github.com/chieftools/testssl.go/internal/ossl"
	"github.com/chieftools/testssl.go/internal/probe"
	"github.com/chieftools/testssl.go/internal/report"
	"github.com/chieftools/testssl.go/internal/serverdefaults"
	"github.com/chieftools/testssl.go/internal/testcert"
)

type recorder struct {
	service  string
	sections []string
	got      map[string][]report.Finding
}

func (r *recorder) Service(f string) { r.service = f }

func (r *recorder) Section(name string, fs []report.Finding) {
	if r.service == "" {
		panic("section before the service")
	}
	r.sections = append(r.sections, name)
	r.got[name] = fs
}

// TestRun scans an HTTPS server in crypto/tls with each build: every section comes in report order, after the
// service, and the rating has a grade. That the findings are testssl.sh's is checked in the lab (docs/lab.md).
func TestRun(t *testing.T) {
	now := time.Now()
	ca := testcert.NewCA(t, pkix.Name{CommonName: "Test CA"}, now)
	key := testcert.ECKey(t)
	der := ca.Issue(t, testcert.Leaf("example.com", now.Add(-time.Hour), now.Add(90*24*time.Hour)), key)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		w.Write([]byte("hello\n"))
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0) // the scan's probes end many handshakes early
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der, ca.Cert.Raw}, PrivateKey: key}}}
	srv.StartTLS()
	defer srv.Close()

	for _, b := range []*ossl.Build{ossl.Bad102, ossl.OpenSSL35} {
		t.Run(b.Name, func(t *testing.T) {
			d := probe.NewDialer()
			d.Timeout = 5 * time.Second
			rec := &recorder{got: map[string][]report.Finding{}}
			var steps []string
			s, err := Run(context.Background(), d, Options{
				Addr: srv.Listener.Addr().String(), Host: "example.com", OpenSSL: b,
				Headers: headers.Options{AssumeHTTP: true}, Defaults: serverdefaults.DefaultOptions(),
				Progress: func(step string) { steps = append(steps, step) },
			}, rec)
			if err != nil {
				t.Fatal(err)
			}
			if rec.service != "HTTP" {
				t.Errorf("service %q", rec.service)
			}
			if !slices.Equal(rec.sections, report.Sections) {
				t.Errorf("sections %v, want %v", rec.sections, report.Sections)
			}
			grade := ""
			for _, f := range rec.got["rating"] {
				if f.ID == "overall_grade" {
					grade = f.Finding
				}
			}
			// a certificate of an unknown CA caps the grade at T
			if grade != "T" {
				t.Errorf("overall_grade %q", grade)
			}
			if len(s.ClientSims) == 0 || len(rec.got["browserSimulations"]) != len(s.ClientSims) {
				t.Errorf("%d client simulations", len(rec.got["browserSimulations"]))
			}
			t.Logf("%d connections, steps %v", d.Conns(), steps)
		})
	}
}

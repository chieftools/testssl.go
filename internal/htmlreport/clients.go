// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package htmlreport

import (
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/chieftools/testssl.go/internal/clientsim"
	"github.com/chieftools/testssl.go/internal/report"
)

func init() {
	sections["browserSimulations"] = (*page).clientSimulations
}

var clientNames = sync.OnceValue(func() map[string]string {
	m := map[string]string{}
	for _, c := range clientsim.All() {
		m[c.Short] = c.Name
	}
	return m
})

var reClientKx = regexp.MustCompile(`^(\d+) bit (ECDH|DH)\s*(.*)$`)

// run_client_simulation, from findings like "TLSv1.2 ECDHE-ECDSA-AES128-GCM-SHA256      256 bit ECDH (P-256)".
func (p *page) clientSimulations(sr *report.ScanResult, fs []report.Finding) {
	p.ln()
	p.headline(" Running client simulations ")
	if sr.Service == "HTTP" || strings.HasPrefix(sr.Service, "Couldn't determine service -- ASSUME_HTTP") {
		p.headline("(HTTP) ")
	}
	p.headline("via sockets ")
	p.ln()
	p.ln()
	p.outln(" Browser/Client                      Protocol  Cipher Suite Name (OpenSSL)       Forward Secrecy")
	p.outln(strings.Repeat("-", 81+23))
	for _, f := range fs {
		short, ok := strings.CutPrefix(f.ID, "clientsimulation-")
		if !ok {
			continue
		}
		name := clientNames()[short]
		if name == "" {
			name = short
		}
		p.out(" " + pad(name, 36))
		if f.Finding == "No connection" {
			p.outln("No connection")
			continue
		}
		proto, rest, _ := strings.Cut(f.Finding, " ")
		cipher, kx, _ := strings.Cut(rest, " ")
		kx = strings.TrimLeft(kx, " ")
		p.out(proto + "   " + cipher)
		if n := 34 - len(cipher); n > 0 {
			p.out(strings.Repeat(" ", n))
		}
		switch m := reClientKx.FindStringSubmatch(kx); {
		case kx == "no FS":
			p.out("No FS")
		case m != nil:
			bits, _ := strconv.Atoi(m[1])
			text := pad(m[1]+" bit "+m[2], 12) + " " + m[3]
			if m[2] == "ECDH" {
				p.ecdhQuality(bits, text)
			} else {
				p.dhQuality(bits, text)
			}
		case kx != "":
			// a KEM
			p.good(pad(kx, 12))
		}
		p.ln()
	}
}

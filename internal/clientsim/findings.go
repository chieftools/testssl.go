// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package clientsim

import (
	"strings"

	"github.com/chieftools/testssl.go/internal/model"
	"github.com/chieftools/testssl.go/internal/report"
)

// Clients are the clients run_client_simulation simulates for a service: the current ones whose service is
// ANY or matches ("HTTP", or the STARTTLS protocol). Without a service its regex is empty and matches every
// client.
func Clients(service string) []Client {
	var out []Client
	for _, c := range Current() {
		if c.Service == "ANY" || strings.Contains(c.Service, service) {
			out = append(out, c)
		}
	}
	return out
}

// Findings is the browserSimulations section: one clientsimulation-<short> finding per simulated client, in
// client-simulation.txt's order.
func Findings(s *model.Server) []report.Finding {
	if s.ClientSims == nil {
		return nil
	}
	var out []report.Finding
	for _, c := range Clients(s.Service) {
		a, ok := s.ClientSims[c.Short]
		if !ok {
			continue
		}
		out = append(out, report.Finding{ID: "clientsimulation-" + c.Short, Severity: "INFO", Finding: Finding(a)})
	}
	return out
}

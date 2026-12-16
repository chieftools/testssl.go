// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

// Package vulns computes the "vulnerabilities" section of the report from the server model.
//
// Most checks of testssl.sh's vulnerability section only depend on which protocols and cipher suites a server
// accepts, its certificates and its TLS extensions, all of which are in the model already. Those findings are
// derived here without any connection. The verdicts that need a dedicated probe (Heartbleed, CCS injection,
// Ticketbleed, ROBOT, renegotiation, BREACH, TLS_FALLBACK_SCSV, ...) come from model.Probes; this package
// only formats them and handles the cases where testssl.sh decides without probing.
package vulns

//go:generate go run ../../cmd/genlists

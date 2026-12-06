// Package vulns computes the "vulnerabilities" section of the report from the server model.
//
// Most checks of testssl.sh's vulnerability section only depend on which protocols and cipher suites a server
// accepts, its certificates and its TLS extensions, all of which are in the model already. Those findings are
// derived here without any connection. The verdicts that need a dedicated probe (Heartbleed, CCS injection,
// Ticketbleed, ROBOT, renegotiation, BREACH, TLS_FALLBACK_SCSV, ...) come from model.Probes; this package
// only formats them and handles the cases where testssl.sh decides without probing.
package vulns

//go:generate go run ../../cmd/genlists

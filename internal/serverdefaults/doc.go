// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

// Package serverdefaults computes the "serverDefaults" section of the report (testssl.sh's
// run_server_defaults and certificate_info) from the server model.
//
// Session handling, client authentication and the like are measured facts that only need wording. The
// certificate findings are derived from the certificates themselves: testssl.sh reads them from OpenSSL's text
// output, so x509.go rebuilds the parts of that output testssl.sh looks at (name lines, SANs, policies) and
// the code here applies testssl.sh's greps to them. The chain of trust is checked against the root stores
// testssl.sh ships, the way `openssl verify` does it.
package serverdefaults

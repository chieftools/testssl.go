// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

// Package cipherlists computes the "ciphers" section of the report (testssl.sh's run_cipherlists, "Testing
// cipher categories") from the server model. Every category follows from the cipher suites the server accepts
// per protocol, so no connection is needed.
package cipherlists

//go:generate go run ../../cmd/genlists

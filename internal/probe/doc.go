// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

// Package probe is the only part of testssl.go that talks to the network.
//
// It sends the ClientHellos testssl.sh sends (Hello is a port of prepare_tls_clienthello, with the same
// fixed random and key shares), reads the server's reply up to ServerHelloDone, or up to the ServerHello for
// TLS 1.3, and records what it saw in the model. Sending the same bytes matters: which group a server
// picks, and so the "ECDH 253" of a cipher finding, depends on what the client offers.
//
// A Dialer opens every connection of a scan. It keeps the minimum delay between connections, retries a
// connection that couldn't be made or timed out, and counts connections.
package probe

//go:generate go run ../../cmd/genlists

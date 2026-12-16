// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

// Package upstream embeds the data files of testssl.sh, copied verbatim from the commit in COMMIT.
//
// These files are the part of testssl.sh that is data rather than logic: the cipher suite mapping, the client
// handshakes for the client simulation, curves, well-known DH primes and the CA stores. Keeping them byte for byte
// identical to upstream is how testssl.go stays in sync with what testssl.sh tests: update them with
// scripts/sync-upstream.sh, which also copies the script itself and CREDITS.md and regenerates the cipher lists.
package upstream

import (
	"embed"
	"strings"
)

//go:embed etc/*
var Files embed.FS

//go:embed COMMIT
var commit string

// Version is the VERSION of testssl.sh at that commit: what testssl.go emulates and is compatible with.
const Version = "3.3dev"

// Commit returns the testssl.sh commit the data files were copied from.
func Commit() string {
	hash, _, _ := strings.Cut(strings.TrimSpace(commit), " ")
	return hash
}

// ShortCommit is Commit abbreviated the way `git log --format=%h` does, as testssl.sh's GIT_REL_SHORT.
func ShortCommit() string {
	return Commit()[:7]
}

// ReportVersion is the "version" of testssl.go's JSON report: testssl.sh's "VERSION GIT_REL_SHORT", as a
// testssl.sh run from that commit writes it, then "testssl.go" and testssl.go's own version.
func ReportVersion(testsslGo string) string {
	return Version + " " + ShortCommit() + " testssl.go " + testsslGo
}

// MustRead returns the contents of a data file, e.g. "cipher-mapping.txt".
func MustRead(name string) []byte {
	b, err := Files.ReadFile("etc/" + name)
	if err != nil {
		panic(err)
	}
	return b
}

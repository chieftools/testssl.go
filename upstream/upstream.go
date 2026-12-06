// Package upstream embeds the data files of testssl.sh, copied verbatim from the commit in COMMIT.
//
// These files are the part of testssl.sh that is data rather than logic: the cipher suite mapping, the client
// handshakes for the client simulation, curves, well-known DH primes and the CA stores. Keeping them byte for byte
// identical to upstream is how testssl.go stays in sync with what testssl.sh tests: update them by copying `etc/`
// from a newer 3.3dev commit and updating COMMIT.
package upstream

import (
	"embed"
	"strings"
)

//go:embed etc/*
var Files embed.FS

//go:embed COMMIT
var commit string

// Commit returns the testssl.sh commit the data files were copied from.
func Commit() string {
	hash, _, _ := strings.Cut(strings.TrimSpace(commit), " ")
	return hash
}

// MustRead returns the contents of a data file, e.g. "cipher-mapping.txt".
func MustRead(name string) []byte {
	b, err := Files.ReadFile("etc/" + name)
	if err != nil {
		panic(err)
	}
	return b
}

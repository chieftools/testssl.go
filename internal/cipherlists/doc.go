// Package cipherlists computes the "ciphers" section of the report (testssl.sh's run_cipherlists, "Testing
// cipher categories") from the server model. Every category follows from the cipher suites the server accepts
// per protocol, so no connection is needed.
package cipherlists

//go:generate go run ../../cmd/genlists

// Package fs computes the forward secrecy section of the report (testssl.sh's run_fs) from the server model:
// whether FS is offered and with which ciphers, the KEMs, curves and finite field groups, and the signature
// algorithms for TLS 1.2 and 1.3.
//
// The group and signature algorithm lists are measured facts in the model. This package decides which
// findings appear, their order, texts and severities.
package fs

//go:generate go run ../../cmd/genlists

# Changelog

All notable changes to testssl.go are documented in this file.

Changes are grouped by release and type, with the newest release first. Release
dates are available from the linked GitHub releases. Add future changes to the
Unreleased section, then move them into a versioned section with
`bin/release.sh` before tagging a release.

## [Unreleased]

## [0.1.1]

### Fixed

- The TLS 1.3 early data (0-RTT) check sends its HTTP request on the connection that gets the session, as testssl.sh does. Servers that only send session tickets along with an answer, like Cloudflare's, got `early_data` "check failed (no session data)" instead of testssl.sh's "No early data".

## [0.1.0]

### Added

- `testssl-go`, a Go translation of testssl.sh 3.3dev (commit 3bec969) that scans a server and writes the same JSON report (`--jsonfile-pretty`) and HTML page (`--htmlfile`) as testssl.sh's default run, for the options listed in the README. On our 26 lab servers its reports are identical to testssl.sh's with both OpenSSL builds of testssl.sh's image, 1.0.2-bad (amd64) and 3.5.9 (arm64, `--openssl-build 3.5.9`), apart from QUIC on two servers, where only the lab differs.
- A scan measures every fact about the server once and derives the report from it, without OpenSSL or other processes. It takes about 0.15 s of CPU, where testssl.sh takes a median of 47 s in production, and is 5 to 8 times faster on the lab servers.
- The image `ghcr.io/chieftools/testssl.go`, published for every commit to `main` (`latest`, `sha-<commit>`) and every release (`X.Y.Z`, `X.Y`), and binaries for Linux and macOS with every release.

### Known issues

- Servers that only speak SSLv3 are not supported yet: testssl-go ends the report with a `scanProblem` there.

[Unreleased]: https://github.com/chieftools/testssl.go/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/chieftools/testssl.go/releases/tag/v0.1.1
[0.1.0]: https://github.com/chieftools/testssl.go/releases/tag/v0.1.0

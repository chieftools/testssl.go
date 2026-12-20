# Changelog

All notable changes to testssl.go are documented in this file.

Changes are grouped by release and type, with the newest release first. Release
dates are available from the linked GitHub releases. Add future changes to the
Unreleased section, then move them into a versioned section with
`bin/release.sh` before tagging a release.

## [Unreleased]

## [0.1.3]

### Changed

- testssl-go follows testssl.sh commit 3bb3be2 (2026-12-18) instead of 3bec969, so its reports change where testssl.sh's do. `DNS_CAArecord` reads "check skipped as instructed" again for every URI that contains letters, as before testssl.sh's e0c0a665; only IP address URIs keep "not checked IP address scan, no domain to query". The `ALPN` finding separates the protocols with ", " ("spdy/3.1, http/1.1" instead of "spdy/3.1http/1.1"). Cookies count as secure or HttpOnly only when the attribute itself is set, not when the word appears anywhere in the `Set-Cookie` line, and `cookie_httponly` gives the number of HttpOnly cookies instead of the number of secure ones. The HTML page no longer drops the first character of the next entry after a wrapped entry longer than the line.

### Fixed

- The "test failed, around line" findings of the CCS injection check give testssl.sh's current line numbers. They were one line off since the upstream update of 2026-12-07.

## [0.1.2]

### Fixed

- Whether a server has a TLS 1.3 cipher order is decided with testssl.sh's two hellos, which start with suites few servers have. A server that puts ChaCha20 first when the client does (like Fastly's) got `cipher_order-tls1_3` "NOT a cipher order configured" and its suites in the wrong order, where testssl.sh found "server -- server prioritizes ChaCha ciphers when preferred by clients".
- On a TLS 1.3-only server, the service is detected with testssl.sh's own TLS 1.3 hello when its OpenSSL (1.0.2-bad) can't speak TLS 1.3, as testssl.sh does. `service` was "Couldn't determine service -- ASSUME_HTTP set" instead of "HTTP".
- The TLS 1.3 early data check reads the answer until a session ticket comes or the server closes, as `s_client` does, rather than for at most 5 seconds. Servers that send their tickets with a slow answer (Cloudflare in front of a slow origin) got "check failed (no session data)" instead of "No early data".
- The QUIC check ignores every ICMP error, as OpenSSL's QUIC client does, not only "port unreachable". Behind Docker's NAT, a firewall's rejection reaches the socket as "no route to host" (IPv4) or "permission denied" (IPv6), and QUIC was "not offered (but UDP connection succeeded)" instead of "not offered".
- The QUIC check uses zero-length connection IDs, as OpenSSL's QUIC client does. Google Cloud's load balancers close a rejected connection with packets to an empty connection ID, which were dropped: QUIC was "not offered" instead of "not offered (but UDP connection succeeded)".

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

[Unreleased]: https://github.com/chieftools/testssl.go/compare/v0.1.3...HEAD
[0.1.3]: https://github.com/chieftools/testssl.go/releases/tag/v0.1.3
[0.1.2]: https://github.com/chieftools/testssl.go/releases/tag/v0.1.2
[0.1.1]: https://github.com/chieftools/testssl.go/releases/tag/v0.1.1
[0.1.0]: https://github.com/chieftools/testssl.go/releases/tag/v0.1.0

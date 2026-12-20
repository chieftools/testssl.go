# The lab

The corpus checks everything testssl.go derives from a model, but not the measuring: the reports don't say
which handshakes produced them. The probe engine is checked in a lab instead. Run a server on localhost,
scan it with testssl.sh from Cert Chief's image and with testssl.go, and compare the models.

**Only scan servers you run yourself.**

## Setup

All on localhost, in a scratch directory:

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=localhost \
  -addext subjectAltName=DNS:localhost -days 30 -keyout ec.key -out ec.pem
openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=localhost \
  -addext subjectAltName=DNS:localhost -days 30 -keyout rsa.key -out rsa.pem

# a server, here OpenSSL's defaults with an EC and an RSA certificate
openssl s_server -accept 127.0.0.1:44330 -cert ec.pem -key ec.key -dcert rsa.pem -dkey rsa.key -quiet &

# a proxy that counts connections and logs every ClientHello
go run ./cmd/hellolog -listen 127.0.0.1:44331 -to 127.0.0.1:44330 -out hellos.txt &

# testssl.sh as Cert Chief runs it, protocols and server preferences only
docker run --rm --network host -v $PWD:/out ghcr.io/testssl/testssl.sh:3.3dev --quiet --color 0 -p -P \
  --jsonfile-pretty /out/lab.json --ip 127.0.0.1 --nodns none --assume-http localhost:44331

# testssl.go, compared with that report
go run ./cmd/probecheck -addr 127.0.0.1:44331 -sni localhost -report lab.json
```

`s_server` serves one connection at a time, so the proxy closes both sides as soon as one side is done.

## Results (2026-12-06)

`probecheck` compares protocols, the cipher suites per protocol in order with their key exchange, and the
cipher order. On all three servers the models are identical.

| Server | testssl.sh `-p -P` | testssl.go |
|---|---|---|
| OpenSSL 4.1, defaults (TLS 1.2 and 1.3, client order) | 67 connections | 42 |
| OpenSSL 4.1, `-serverpref -prioritize_chacha`, every suite, TLS 1.0 to 1.3 | 167 | 140 |
| OpenSSL 3.2, RSA only, TLS 1.0 to 1.2, `-serverpref -groups secp384r1:prime256v1:ffdhe3072`, 5 suites | 42 | 18 |

testssl.sh's numbers include a few checks of `-P` that testssl.go doesn't do yet (NPN, ALPN, the default
protocol). Most of the difference: testssl.go takes the protocols from the same hellos that find the cipher
suites, and decides the cipher order with one or two hellos instead of four.

Finding the cipher suites takes one handshake per suite either way: a ServerHello names one suite. On top of
that come two hellos per protocol that the server rejects (one ends the s_client phase, one the socket phase,
see below), so a server with few suites is cheap and one with every suite is not.

## What testssl.sh sends, and why it matters

The proxy's log shows that testssl.sh enumerates suites with two different ClientHellos: `openssl s_client`
for the suites its OpenSSL supports, its own hello (`tls_sockets`) for the rest. They offer different
groups. testssl.sh's own hello offers a long curve list ending in ffdhe2048 and ffdhe3072, s_client's offers
X25519, P-256, X448, P-384 and P-521. A server picks its key exchange from what is offered, so the "ECDH 253"
or "DH 2048" of a cipher finding depends on which hello found the suite. In the lab, OpenSSL negotiated
ffdhe2048 (RFC 7919) from testssl.sh's own hello and P-521 with its curve list, while s_client got
X25519 and a DH group sized by the cipher.

So `internal/probe` reproduces both: `Hello` is a port of `prepare_tls_clienthello` (byte for byte, testssl.sh
uses a fixed random and fixed key shares), `OpenSSLHello` builds what s_client sends, and
`internal/ossl/ciphers-*.txt` list the suites each OpenSSL supports. `TestHellosMatchTestssl` compares both
with hellos captured from testssl.sh (`internal/probe/testdata/hellos.txt`).

## Two OpenSSL builds

Production runs the image on x86_64, where testssl.sh uses its bundled OpenSSL **1.0.2-bad**
(`/home/testssl/bin/openssl.Linux.x86_64`, 1.0.2k-dev with SSLv2, SSLv3, zlib and the old ciphers). On arm64
(a Mac) the same image falls back to the system's **3.5.9**. So the lab runs testssl.sh with
`docker run --platform linux/amd64` for production's results; the earlier lab results in this file are from
3.5.9. testssl.sh uses the second OpenSSL (OPENSSL2, the image's 3.5.9) only where 1.0.2 can't: the early
data test, and a switch for TLS 1.3-only hosts (`determine_optimal_proto`, which none of the lab servers
trigger, see PLAN.md).

`internal/ossl` describes both builds (its `HAS_*` flags, curves, default cipher list and `ciphers -V` table);
`Scan.OpenSSL` picks one (`probecheck -openssl 1.0.2-bad|3.5.9`, default 1.0.2-bad), and `oracle` reads it
from a report's `openssl` field. What depends on it:

- **s_client's hello.** 1.0.2 has no TLS 1.3: record version 0301, its 111-suite default list without a
  `-cipher`, the 28 curves with an ECC suite, no supported_versions or key shares, zlib unless `-no_comp`.
  `-cipher` lists keep their order without PSK, SRP and unknown suites; nothing left means no connection.
  `TestHellos102MatchTestssl` rebuilds 270 hellos from the s_client options that produced them.
- **testssl.sh's own TLS 1.3 hellos that it decrypts** ("all", "all+") offer only the groups the OpenSSL can
  derive a key with: no X25519, X448 or ML-KEM with 1.0.2, which also gets zlib certificate compression.
  A reply in a group it can't derive stays undecrypted (`TestSockets102MatchTestssl`, `TestDecryptTLS13`).
- **The flows.** 1.0.2's s_client never gets TLS 1.3, so `get_server_certificate` takes the TLS 1.3
  certificates with its own hello, the certificate without SNI comes from its own TLS 1.3 hello, session
  resumption and client authentication are TLS 1.2 (a required client certificate fails the TLS 1.2 handshake:
  "required" where 3.5.9 says "optional"), the fallback test can use SSLv3, and CRIME uses s_client with zlib.
- **Texts.** run_http_header's "HTTP header was repeatedly zero" names the missing X25519/X448 curves, and
  an unexpected fallback result is MEDIUM with 1.0.2 (its `ssl23_write` reports any failed handshake) but WARN
  with 3.5.9.

For the TLS 1.2 handshakes testssl.go completes itself (resumption, client authentication, tickets), the hello
offers 1.0.2's default suites and curves in its order, but only those it implements (AES-GCM, ChaCha20,
AES-CBC; P-256, P-384, P-521). A server that would pick a binary or brainpool curve from the full list picks
one of those instead; no host in the corpus offers such curves.

**How the 1.0.2 hellos were captured.** The proxy (`cmd/hellolog`) logs every hello but not which command
sent it. So: a full scan with `--openssl` pointing to a wrapper script that logs each command line
(`fullw.sh`, logs in `ocmd/`), then those commands replayed one by one inside the amd64 image against a
local proxy (`replay/run.sh` with a linux build of hellolog), giving each hello its command. The 1.0.2
socket hellos come from the proxy logs of the full amd64 scans (`full64t.sh`).

**Result.** With 1.0.2-bad, `probecheck` matches testssl.sh's amd64 reports of all 18 server-defaults labs
(protocols, ciphers and their order, forward secrecy, server defaults, HTTP headers, vulnerabilities but the
probes not ported yet), with 3.5.9 the arm64 ones, and the vulnerability labs with 1.0.2 differ only in
`HTTP_headerTime`, the Date of a live server.

## Forward secrecy (run_fs)

`probecheck` also derives the `fs` section (`fs.Findings`) from the measured model and compares it with
the report when that has one (`testssl.sh -f`). Five servers, from `lab.sh` in the scratch directory:
the three above, an OpenSSL 3.5 server with
`-groups sect571r1:brainpoolP384r1:secp256k1:X448:prime256v1:ffdhe4096:brainpoolP256r1tls13`, and one with an
ECDSA certificate only, two ECDSA suites and TLS 1.3 with ChaCha20 only. All five sections are identical:
KEMs (curveSM2MLKEM768 included), curves (sect571r1, brainpool for TLS 1.3), RFC 7919 groups, the
Oakley Group 14 fallback, and the signature algorithms of TLS 1.2 and 1.3.

| Server | testssl.sh `-f` | testssl.go, run_fs part |
|---|---|---|
| 1 (defaults) | 72 connections | 37 |
| 2 (every suite) | 96 | 39 |
| 3 (RSA, 5 suites) | 31 | 15 |
| 4 (many groups) | 92 | 35 |
| 5 (ECDSA, ChaCha20) | 33 | 19 |

The curve, group and signature algorithm tests take exactly as many connections as in testssl.sh (37 of
its 72 on server 1). The saving: testssl.sh's run_fs enumerates the forward secret ciphers again (32
connections on server 1), testssl.go takes them from the cipher list it already has.

What run_fs sends, as the log shows:

- **Curves with s_client.** testssl.sh's OpenSSL knows 29 curves, more than the 28 s_client takes, so
  they are tested in two halves of the curve table; the first half holds only deprecated curves. Each
  half once with TLS 1.3 enabled (`-no_ssl2`, which `s_client_options` drops because OpenSSL 3.5 doesn't
  know it: no protocol option at all) and once with `-no_tls1_3`. `@SECLEVEL=0` keeps TLS 1.0 enabled,
  so these hellos carry the SCSV. An empty cipher list is left out of the command line, so s_client
  then offers its default list at the default security level (TLS 1.2 and up, no SHA1 signatures).
- **Curves with testssl.sh's own hello**, with all curves in a `supported_groups` extension of its own,
  first TLS 1.3, then TLS 1.2. This finds curves the image's OpenSSL lacks (curveSM2).
- **RFC 7919 groups** the same way; without any, the group of a TLS 1.2 DHE handshake, named after its
  prime from `etc/common-primes.txt`.
- **Signature algorithms**: TLS 1.2 with one suite per authentication type, the algorithm read from the
  ServerKeyExchange; TLS 1.3 with the CertificateVerify, which is encrypted. testssl.sh decrypts the
  handshake with its static key shares (`TLS13_KEY_SHARES` in `etc/tls_data.txt`); testssl.go does the
  same (`internal/probe/tls13.go`), for X25519, the NIST curves, ffdhe, ML-KEM and the hybrids, with
  AES-GCM and ChaCha20-Poly1305. In this "all+" mode testssl.sh offers no certificate compression, as
  the image's OpenSSL has no zlib.

## Certificates (run_server_defaults)

`probecheck` also measures the certificates (`Scan.Certs`) and compares the certificate findings of
`serverDefaults` with a `testssl.sh -S` report (`--ip 127.0.0.1` with a host name, as Cert Chief runs it).
Two more servers, with certificates from a small lab CA:

- **6:** OpenSSL 3.5, an RSA and an EC certificate, each with the intermediate, a stapled OCSP response, and
  an SCT extension on the RSA certificate (`-serverinfo`).
- **7:** TLS 1.3 only, an EC certificate for `lab.test` and another one for clients without SNI.

All seven servers give identical findings: number and order of certificates, chains, OCSP stapling,
"yes (TLS extension)" for certificate transparency, the CN a client without SNI gets (from a TLS 1.3
handshake on server 7), and the session ticket lifetime.

| Server | certificate handshakes, testssl.go | testssl.sh in a full scan |
|---|---|---|
| 1 (defaults, RSA + EC) | 13 | 14 |
| 6 (RSA + EC, staple, SCT) | 13 | 14 |
| 7 (TLS 1.3 only) | 7 | 9 |

testssl.sh retries the last protocol of its TLS 1.2 loop without status_request when no protocol
answered, even a protocol it knows is off: an SSLv3 hello to servers without SSLv3. testssl.go skips it.

What run_server_defaults sends:

- **TLS 1.2 and lower**, testssl.sh's own hello with status_request and signed_certificate_timestamp: one
  cipher list for RSA, one for all other authentications; the suite the server picks names the key, and
  the next handshake leaves that authentication out, until nothing answers.
- **TLS 1.3, by signature algorithm.** For RSA, ECDSA, EdDSA and ML-DSA testssl.sh runs `s_client -tls1_3
  -sigalgs <the algorithms of its OpenSSL whose name contains rsa, ecdsa, ed, mldsa> -status`; without a
  cipher option that hello has the default security level, so four suites and no SHA-1 or SHA-224
  algorithms. s_client completes the handshake and waits up to 2 s for a session ticket, where the
  ticket lifetime comes from; testssl.go finishes the handshake the same way. SM2 and SLH-DSA go through
  testssl.sh's own hello, as its OpenSSL doesn't know them.
- **Without SNI:** TLS 1.1 handshakes for each TLS 1.2 type found (only if TLS 1.1 may be offered), else a
  plain `s_client` (`@SECLEVEL=0:ALL:COMPLEMENTOFALL`, all TLS 1.3 suites).
- **SCTs:** with more than one certificate, one more handshake per certificate that has no SCTs itself.

The stapled response is judged in `serverdefaults` from its bytes (`check_revocation_ocsp`): only when a root
store verified the chain and the server sent the issuer, with `golang.org/x/crypto/ocsp`.

## The rest of the server defaults

`probecheck` then runs `Scan.Defaults` and compares every finding of `serverDefaults`: TLS extensions,
session tickets, session IDs, resumption by ticket and by ID, early data, certificate compression, client
authentication with the CA list, and TLS_timestamp. Eleven more servers, all with the lab CA's RSA
certificate and chain:

| Server | What it tests |
|---|---|
| 8 | OpenSSL 3.5 `-early_data`: early data accepted, `early_data/#42` from the ticket |
| 9 | `-no_ticket` (TLS 1.3 tickets stay, stateful) |
| 10 | `-num_tickets 0`: no TLS 1.3 ticket, early data "check failed (no session data)" |
| 11 | `-no_ticket -no_cache`: no resumption at all |
| 12 | `-verify 1`: optional client certificate, CA list, CertificateRequest extensions |
| 13 | `-Verify 1`: required client certificate, which s_client still calls optional with TLS 1.3 |
| 14 | Debian's OpenSSL in Docker with `-cert_comp`: zlib and zstd certificate compression |
| 15, 16 | TLS 1.2 only, with `-verify 1` and `-Verify 1` |
| 17 | TLS 1.2 only, `-no_ticket`: resumption by session ID only |
| 18 | TLS 1.3 only, `-num_tickets 0`: no session at all |

All eighteen servers give identical `serverDefaults` sections, and the reports of `-p -P` and `-f` from
before still match. testssl.go needs 10 handshakes for the certificates and 1 to 8 more for the rest; a
`testssl.sh -S` run made 191 connections to server 8 and 228 to server 14 (most of that is its own
protocol and cipher detection, which `-S` runs too).

What the rest of run_server_defaults sends, and what testssl.go does instead:

- **TLS extensions** are collected from the output of handshakes testssl.sh makes anyway: its parser's
  lines for its own hellos, `s_client -tlsextdebug` for s_client's. The two name some extensions
  differently, and s_client also prints the extensions of the HelloRetryRequest, the CertificateRequest
  and the NewSessionTicket, so `internal/probe/extensions.go` keeps both tables. One extra hello
  (`determine_tls_extensions`: CBC suites, max fragment length, client certificate URL, truncated HMAC, SCT,
  encrypt-then-mac, extended main secret and ALPN) runs only when the server has a CBC suite and
  encrypt-then-mac wasn't seen yet.
- **Certificate compression:** TLS 1.3 hellos offering the methods not found yet. The image's OpenSSL has
  no zlib, so testssl.sh's own hello is used.
- **Session ticket:** the lifetime comes from the TLS 1.3 certificate handshakes. Only without one,
  `s_client -no_tls1_3` tries TLS 1.2, and testssl.go completes a TLS 1.2 handshake for it
  (`internal/probe/tls12.go`: ECDHE, DHE and RSA key exchange, GCM, ChaCha20 and CBC with and without
  encrypt-then-mac, extended main secret).
- **Resumption:** two connections each, by ticket and by session ID (`-no_ticket`). For TLS 1.3
  testssl.go resumes with a PSK and its binder, after a HelloRetryRequest too; the ticket test reuses the
  ticket from the certificate handshake, so it needs one connection. For TLS 1.2 it resumes by session ID or
  ticket.
- **Early data:** s_client sends it only when the ticket allows it (`max_early_data`), so a ticket without
  the early_data extension needs no connection at all. Otherwise one resumption with the request as early
  data, encrypted with the client early traffic keys.
- **Client authentication** comes from the CertificateRequest of the first s_client handshake; for TLS 1.2
  one completed handshake without a certificate tells optional from required.
- **TLS_timestamp** reads the time in the random of the last ServerHello testssl.sh's parser saw (TLS 1.3
  included, see the quirks in PLAN.md); only without one, tls_time's own hellos.

The new hellos (`determine_tls_extensions`, the compression hellos with their shrinking method list,
`-tls1_3` with and without `-no_ticket`) are in `testdata/hellos.txt` too. The lab definitions: `lab.sh`
(servers 1–7), `lab2.sh` (8–14, ports 44400–44460), `lab3.sh` (15–18, ports 44470–44500) in the scratch
directory, each server with the proxy on the next port.

**When Cert Chief's testssl.sh image gets a different OpenSSL, these have to follow:** capture new hellos with
the proxy, add a `Build` to `internal/ossl` (flags from the image's `--debug` banner, the cipher list with the
command in the table's header), update `osslSupportedCurves` (`internal/probe/fs.go`, from
`openssl list -tls1_2 -tls-groups` and `-tls1_3`), and compare.

## The HTTP request (run_http_header and the header checks)

testssl.sh asks for the URL path three times: `service_detection` sends its GET with `s_client -quiet`, then
`run_http_header` sends it in the background, waits up to 5 seconds (`wait_kill`) and, if that finished,
sends it once more in the foreground. HPKP adds a fourth connection (`s_client -showcerts`) for the chain.
testssl.go sends the same request once, on a handshake with the hello of those s_client calls
(OpenSSL's whole cipher list, TLS 1.0 to 1.3, SNI), completed by its own TLS 1.3 or TLS 1.2 client
(`internal/probe/http.go`). It reads the answer until the server closes, sends an alert or 5 seconds have
passed, and keeps the bytes, the time and the chain (`model.HTTPResponse`). Everything else is derived from
that in `internal/headers`: the service, the status, the clock skew, HSTS, HPKP, the banners, the cookies
(F5 and NetScaler decoding included), the security headers and the reverse proxy banners. A server that
keeps the connection open after its answer gets testssl.sh's "(± 1.5)" and 5-second correction, as with
`wait_kill`.

The lab server is `rawhttps` in the scratch directory: Go's crypto/tls (TLS 1.3, and a TLS 1.2-only listener
with ECDHE-RSA-AES128-SHA), which answers each path with the bytes of `cases/<path>.raw`, `{{NOW}}` replaced
by its current time. `probecheck -path /<case>` compares `service` and every `headerResponse` finding with
testssl.sh's (`--assume-http -h https://lab.test:port/<case>`), CWEs included. The clock skew may differ by
up to 2 seconds, or for a fixed Date by the time between the two scans.

| Cases | What they test |
|---|---|
| full, lowercase, multi-sec, ctrl | every security header, duplicates, lowercase names, a leading space, control characters, quotes and backslashes |
| st-*, redir-* | 100, 202, 206, 301/302/307 to http and https, 400, 401, 404, 503, 520, no reason phrase |
| hsts-* | max-age 0, quoted, missing, too short, text, twice; includeSubDomains and preload as words |
| date-*, nodate | RFC 850, asctime, CET, two Date lines, garbage, `DATE:`, a non-numeric Age |
| server-*, ipv4 | Server line edge cases (`Server:x`, `Server-Timing`, `Servers:`), IPv4 addresses in headers |
| cookies-* | F5 (IPv4, IPv6, routed domains, encrypted, the stop at an empty value), NetScaler, secure and HttpOnly counts |
| hpkp-* | pins of the leaf, the intermediate, a root from ca_hashes.txt and a backup; one pin, report-only, both, twice |
| lf-only, nobody-blank, garbage, smtp, mongo | LF line ends, no blank line, no HTTP at all, another service |
| hang-headers, silent-nothing, close-empty | an answer without close (5 s), no answer, a close without answer |

All 52 cases are identical on TLS 1.3, and the 5 run on TLS 1.2 (CBC with HMAC-SHA1) too. testssl.go makes
1 connection for the request. The answers and testssl.sh's reports are the golden files of
`internal/headers/testdata/lab`, which `go test` replays without a network. The 12 cases with cookies were
rerun with testssl.sh 3bb3be22 (2026-12-20, its new `cookie_secure` and `cookie_httponly` counts, with another
certificate, which none of them looks at): the 5 reports that changed (cookies-f5, cookies-flags,
cookies-nsc, full, lf-only) replaced the old ones, the other 7 were the same.

Not done yet: the request on servers with only SSLv3, or with a suite outside the ones
`internal/probe/tls12.go` implements (`probe.ErrHTTPUnsupported`); TLS 1.0 and 1.1 are done since 2026-12-09
(see Whole reports). testssl.go also assumes that testssl.sh's
repeat of the request gets the same answer; on a server that answers differently each time, they can differ.

## Protocol answers, NPN, ALPN and QUIC (run_protocols, determine_sizelimitbug, run_npn, run_alpn)

`Scan.Protocols` measures what the protocols section reports beyond the protocols and suites `Ciphers`
found, and `Scan.QUIC` the QUIC line:

- **The pretest**: determine_sizelimitbug's TLS 1.2 hello with 129 suites (11 not in `TLS12_CIPHER`, then
  `TLS12_CIPHER`), when TLS 1.2 is offered. Its reply also gives the NPN protocols.
- **Downgrade answers**: for each protocol the server doesn't offer, run_protocols' own hello for it
  (`TLS_CIPHER` for SSLv3 to TLS 1.1, `TLS12_CIPHER` for TLS 1.2, the TLS 1.3 suites with
  `TLS12_CIPHER_OFFERED` and the renegotiation SCSV for TLS 1.3). A ServerHello of another version makes
  the "downgraded" findings, an alert or a close the "not offered" ones.
- **TLS 1.3 drafts**: run_protocols' two loops, offering only versions not found yet: drafts 18 to 22 with
  the key shares in extension 40, then drafts 23 to 28 (and the final version if it's missing) in extension
  51. On a server without drafts that's two hellos.
- **NPN**: run_npn asks `s_client -nextprotoneg` (with `-no_tls1_3` on 3.5.9), but the list a server
  advertises doesn't depend on the client, so the pretest's ServerHello gives it. Only without the pretest
  (no TLS 1.2) does testssl.go send run_npn's socket fallback, `tls_sockets "03" "$TLS12_CIPHER" "all"`.
- **ALPN**: run_alpn makes one s_client handshake for each of 13 protocols and keeps those the server
  selects. testssl.go offers all that are left in the same s_client hello until the server selects none:
  one handshake per protocol the server has, plus one. A server selects one of its protocols whenever the
  lists share one, so the set is the same.
- **QUIC** (HTTP only): sub_quic runs `s_client -quic -alpn h3` for 3 seconds. testssl.go makes the same
  handshake with quic-go over a connected UDP socket: a certificate is "offered", the server ending the
  connection (a CONNECTION_CLOSE) is LOW "not offered (but UDP connection succeeded)" (upstream tests
  `[[ "$has_https_rr_h3" ]]`, which is always true, so the HTTPS RR text is always added), and 3 seconds
  without either is "not offered". A closed port gives "not offered" too: OpenSSL's QUIC client ignores the
  ICMP port unreachable and waits, and so does testssl.go.

The lab is `protolab.sh` in the scratch directory, with `protosrv` (crypto/tls and quic-go servers, and a
proxy that closes on a ClientHello with more than 128 suites):

| Server | testssl.sh and testssl.go |
|---|---|
| s_server, NPN `h2,http/1.1`, ALPN `h2,http/1.1,grpc-exp`, QUIC server on the UDP port | NPN "offered with h2, http/1.1 (advertised)", `ALPN_HTTP2` h2, ALPN "http/1.1grpc-exp", QUIC OK "offered" |
| s_server up to TLS 1.1, NPN `spdy/3,http/1.1`, a QUIC server with ALPN h3-29 only | TLS1_2 MEDIUM and TLS1_3 INFO "downgraded", NPN "offered with spdy/3, http/1.1 (advertised)", ALPN "not offered", QUIC LOW "not offered (but UDP connection succeeded)…" |
| crypto/tls, ALPN `http/1.1,spdy/3.1,h2` (no NPN), no QUIC | NPN "not offered", ALPN "spdy/3.1http/1.1" (three found in four handshakes, from the TLS 1.3 encrypted extensions with 3.5.9), QUIC "not offered" |
| the first behind the 128-suite proxy | MEDIUM "128 cipher limit bug" (testssl.go's pretest; see below) |
| s_server TLS 1.0 only | TLS1_1 CRITICAL "TLSv1.1 is not offered, and downgraded to a weaker protocol", TLS1_2 and TLS1_3 "downgraded" |

The pretest, protocols and serverPreferences sections are identical on these and on the eighteen labs,
with 1.0.2-bad and 3.5.9, and so are testssl.go's hellos for them: hellolog's captures match testssl.sh's
hello for hello, ignoring the random values, key shares, padding and the ALPN list. On a server without
TLS 1.0 and 1.1 and with three ALPN protocols testssl.go makes 10 connections here, testssl.sh 18 (13 of them
ALPN), plus QUIC's one each.

Docker Desktop's host network doesn't carry the containers' UDP to the Mac's 127.0.0.1, so testssl.sh in
the image says "not offered or timed out" for every QUIC server here. The QUIC rows come from testssl.sh run
natively with OpenSSL 3.5.9 (`--openssl`), which gives all three outcomes.

Two gaps showed up besides:

- **Servers with the 128-suite limit**: fixed 2026-12-15, see "The 128 cipher limit" below.
- **TLS 1.0 and 1.1-only servers**: testssl.go now completes TLS 1.0 and 1.1 handshakes (2026-12-09), so the
  resumption, HTTP and later findings match there too (see Whole reports). These labs also showed `cert_keyUsage` counting
  anonymous suites (AECDH) as key agreement with the certificate, a HIGH finding testssl.sh doesn't make; its
  certificate handshakes offer only `aRSA:eRSA:aDSS:aDH:aECDH:aECDSA`. Fixed.

## The 128 cipher limit (determine_sizelimitbug)

Some servers (old Cisco ASA and ACE) close the connection on a ClientHello with more than 128 suites. No
server of the corpus has the limit. testssl.sh traced with `bash -x` behind protosrv's proxy, which logs
every hello's suites, never offers such a server more than 128 at a time except in the pretest:

- **No cipher order**: `ciphers_by_strength` always offers the suites in bundles of at most 128, the ones
  its OpenSSL supports with s_client and the others with its own hello, to every server.
- **A cipher order**: `cipher_pref_check` bundles its own hellos for TLS 1.2 only when the pretest failed
  (`SERVER_SIZE_LIMIT_BUG`), and with an OpenSSL that has more than 127 suites (1.0.2-bad, which has no
  `ciphers -s`) its s_client part becomes `check_tls12_pref`, two lists of under 128.
- **Elsewhere**: `run_server_defaults` splits its certificate list `aDSS:aDH:aECDH:aECDSA:aGOST` into
  `aDSS:aDH:aECDH` and `aECDSA:aGOST`, run_beast leaves out the three SRP suites and run_cipherlists 8
  OBSOLETED ones.

So testssl.sh finds every suite of such a server, and so must testssl.go. `Ciphers` offers its long lists
in one hello, as before, but a hello of more than 128 suites that gets no answer at all (neither a
ServerHello nor an alert) sends the pretest, which `Protocols` would send anyway when TLS 1.2 is offered
and now reuses. If the pretest fails too, the protocol starts over with its suites in bundles of at most
128 (testssl.sh's sizes: as few as needed, all the same size but the last), and so do the protocols after
it. A server without the limit answers a long hello, so it costs nothing. Certificates and BEAST follow
testssl.sh's lists.

The same traces showed that 3.5.9's `TLS_CIPHER_OSSL_SUPPORTED` comes from `openssl ciphers -s`, which
leaves out every PSK key exchange and SRP: s_client doesn't send those without a PSK callback or SRP user,
so its `-tls1_2` hello with all of them has 89 suites, not 155. `ossl.Build.Supports` and `Offers` now
follow that (`CiphersS`); 1.0.2-bad has no `-s` and leaves out only plain PSK and SRP on the wire.

The lab is `p3lab.sh` and `p5lab.sh` in the scratch directory (rebuilt 2026-12-15 with a new PKI after the
scratch directory was cleared), `plrun.sh` scans one server with Cert Chief's options, both builds and
both tools:

| Server | 1.0.2-bad | 3.5.9 |
|---|---|---|
| protolab 3: s_server (NPN, ALPN, no cipher order) behind the proxy | identical | identical |
| s_server with a cipher order, every suite, TLS 1.0 to 1.3, behind the proxy | identical | identical |
| the same without the proxy, protolab 0, 2 and 4 | identical | identical |

Behind the proxy testssl.go finds the same 52 cipher suites as without it, with two hellos closed (the
first long one and the pretest; testssl.sh has one to three), in 173 to 178 hellos where testssl.sh makes
255 to 307.

## Client simulation (run_client_simulation)

run_client_simulation replays the recorded ClientHello of each of the 33 current clients of
`etc/client-simulation.txt` (`client_simulation_sockets`: the server name replaced, a HelloRetryRequest
answered with testssl.sh's own key share) and shows the protocol, suite and key exchange the server picked.
`Scan.ClientSim` replays the same bytes, but only as many as `clientsim.Simulate` needs:

- **No common protocol, or no suite the server accepts with it:** "No connection" without asking.
- **The suite:** a server picks it from the suites the client offers, so it depends only on those the
  server accepts with that protocol: as a set when the server has its own order (and then only its first
  choice among them matters), only the first when the client's order decides, and the whole list for
  servers that prioritize ChaCha (BoringSSL's equal preference groups let the client's order decide within
  a group). Clients with the same suites get the same suite.
- **The group:** picked independently of the suite, from the client's groups (ECDHE) or key shares (TLS
  1.3). A replayed client's group stands for any client with the same groups. Beyond that `Simulate` learns
  how the server picks from what it picked so far: the client's first group, or a ranking of its own. It
  predicts a group only where every explanation the replies leave open agrees, and never one that would
  need a HelloRetryRequest. The replays the suites need check those predictions on the way.
- **Clients that speak only for themselves:** a client whose groups lack the curve of the server's ECDSA
  certificate (up to TLS 1.2 some servers then refuse it, others don't); a protocol the client allows only
  in its legacy version, not in supported_versions (servers that know TLS 1.3 refuse it, older ones
  negotiate it); Java 11.0.2, which some servers give TLS 1.2 where every other TLS 1.3 client gets TLS 1.3.
  A reply that fails, or that brings another protocol than expected, also speaks only for clients with
  exactly the same offer.

Against the corpus, with testssl.sh's answers standing in for the replays (`-section clientsim`), every
section comes out as testssl.sh wrote it, spaces included, except 5 scans in which testssl.sh's own results
were flaky (`TLS1_3: unexpected results`, a single client without a connection): 9.4 handshakes per server
instead of 33.

The labs:

| Lab | Handshakes (of 33) | testssl.sh and testssl.go |
|---|---|---|
| labs 1 to 18 (full reports with 1.0.2-bad, `-c` with 3.5.9) | 4 to 17 | identical, HelloRetryRequests included (X448 for the OpenSSL clients on lab 4) |
| `cslab.sh`: TLS 1.2 DHE with the RFC 7919 ffdhe2048 parameters, ECDHE with P-384 | 5 | identical, "2048 bit DH  (ffdhe2048)" |
| `cslab.sh`: TLS 1.3 only with `-groups ffdhe3072:ffdhe2048` | 7 | identical: a HelloRetryRequest for ffdhe2048 for the clients offering it, "No connection" for the rest |
| `cslab.sh`: DHE with the 4096 bit RFC 3526 group, server order, TLS 1.0 to 1.2 | 5 | identical, "4096 bit DH" without a name, and the clients' DH limits |
| the protolab | 5 to 10 | identical, the 128-suite proxy included since 2026-12-15 |

The TLS 1.1-only s_server of the protolab is where the legacy version rule came from: Java 17 and OpenSSL
1.1.1 list only TLS 1.3 and 1.2 in supported_versions, and OpenSSL 3.5 refuses them, while a TLS 1.1 answer
from another client had stood in for them.

Pinning the image for both builds: the tag's digest is a multi-arch index, which OrbStack won't pull a
second time for another platform ("cannot overwrite digest"). `docker buildx imagetools inspect` lists the
per-platform manifests (each `Name:` comes before its `Platform:`), and pulling the linux/amd64 one by digest
gives the same commit with 1.0.2-bad.

## Vulnerability probes (run_vulnerabilities)

`vulns.Needs` says which checks of a server need a connection; `Scan.Vulns` makes them
(`internal/probe/vulns.go`, `renego.go`) and the vulns package turns the verdicts into findings. Four lab
servers cover the full scans: V1 and V3 are `rawhttps` (TLS 1.3, and TLS 1.2 only), V4 OpenSSL 3.5's
s_server with TLS 1.0 to 1.3 and all suites at security level 0, V5 OpenSSL 3.2's with TLS 1.0 to 1.2 and
three suites, RSA key transport among them. `probecheck` compares every section; with 1.0.2 the only
difference is `HTTP_headerTime` of the Go servers, the live Date header.

### Renegotiation (run_renego)

testssl.sh makes two s_client connections with the same hello: one for "Secure Renegotiation IS (NOT)
supported", the renegotiation_info of the ServerHello, and one into which a shell loop feeds an `R` line
every 0.25 seconds, attempts + 1 times (10 attempts for HTTP, 1 otherwise), each a renegotiation. Its exit
code, a `closed` line, a watchdog of attempts × 3 + 3 seconds and the number of `RENEGOTIATING` lines make
the verdict. testssl.go makes one connection for both: its ServerHello gives secure_renego, and it
renegotiates on it as s_client does (a new ClientHello with the previous verify_data, a full handshake
inside the protected connection), with the same pause and the same deadline.

The lab is `renlab.sh` in the scratch directory: OpenSSL 3.5's s_server with `-client_renegotiation`, as
HTTP (`-www`) and not (`-rev`), node.js (three renegotiations, then a failure), and `renegproxy` in front of
them, which closes, resets or stops answering after a number of renegotiations. Without
`-client_renegotiation` OpenSSL 3 refuses with a no_renegotiation warning, crypto/tls with a fatal
unexpected_message.

| Server | testssl.sh -R and testssl.go |
|---|---|
| allows renegotiation, HTTP / not HTTP | HIGH "VULNERABLE, DoS threat" / MEDIUM "VULNERABLE, potential DoS threat" |
| refuses (alert, close, reset) at the first | "not vulnerable" |
| node.js, or a close at the third | "not vulnerable, mitigated" (disconnect after 4/10, 3/10) |
| stops answering, HTTP / not HTTP | "not vulnerable, mitigated" after 33 s / "likely not vulnerable (timed out)" after 6 s |
| not HTTP, closes at the second | MEDIUM "VULNERABLE, potential DoS threat" (two `RENEGOTIATING` lines count as success) |
| HTTP, closes right after the first handshake (an s_server reading EOF on its standard input) | "not vulnerable, mitigated" (disconnect after 0/10): s_client prints `closed` before the first `R` |

All twelve servers give the same verdicts with both builds. testssl.sh's own result races its loop against
s_client: with 24 emulated amd64 containers at once, or even two, the same servers came out as "mitigated
(0 successful reneg within 10 in 33s(timeout))" or as vulnerable where they weren't. The table is what an
unloaded run gives, which production's history agrees with (no target changed this finding between
scans); testssl.go gives it every time. The servers that refuse take one renegotiation, those that allow it
eleven; OpenSSL's s_server answers each after its first late, because its `-www` loop sleeps a second when a
read would block.

### Ticketbleed (run_ticketbleed)

testssl.sh gets a session ticket with `s_client -tls1_2`, then sends a fixed ClientHello with that ticket
and a 6-byte session ID, up to three times; an F5 that answers with a 32-byte session ID padded with
changing memory is vulnerable. The ticket travels as text: s_client's hex dump, a sed pipeline, and printf.
testssl.go renders the dump as OpenSSL does and applies the same text steps (`ticketDump`,
`ticketbleedHello`), so it sends the same bytes, quirks included:

- The extensions length is fixed at 0x015b, right only for a 194-byte ticket; with any other ticket the
  hello is malformed, and a server rejects it with an alert ("not vulnerable").
- A ticket of 256 bytes or more gets a three-digit length (`dec02hex`), one byte too many.
- OpenSSL puts a `-` after the eighth byte of a dump line, also when it is the last byte (a ticket length
  of 8 mod 16), and 1.0.2 replaces trailing spaces and NULs with `<SPACES/NULS>`. Both leave a `\x`
  without hex digits, where coreutils' printf (the image's, which `choose_printf` picks) stops writing; the
  server waits for the rest of the record and testssl.sh reads nothing for 5 seconds ("not vulnerable").
  testssl.go knows that outcome without sending.

The lab is `tlab.sh` in the scratch directory: `ticketsrv`, a crypto/tls server whose tickets are fixed
bytes (`WrapSession`) of 160, 194, 200 and 300 bytes or ending in a NUL, and two that answer the hello like
a vulnerable F5 (fresh padding each time) or by echoing the session ID. All verdicts are the same as
testssl.sh's with both builds, and the hellos byte for byte (`testdata/ticketbleed-hellos.txt`). crypto/tls
answers the one well-formed hello (194 bytes) without a session ID, which testssl.sh reports as
`DEBUG test failed, non reproducible results`. testssl.go makes 1 to 4 connections, as testssl.sh does, or 1
when printf would break off.

### ROBOT (run_robot)

Each test is a handshake with testssl.sh's own hello of RSA key transport suites, then a ClientKeyExchange
whose premaster secret is encrypted with the RSA key of that handshake's certificate (`parse_tls_serverhello`
writes it to `$HOSTCERT`), padded correctly (test 0) or wrongly (tests 1 to 4). Iteration 0 sends a
ChangeCipherSpec and a fixed Finished after it, iteration 1, when 0 found no difference, only the
ClientKeyExchange; each answer is one read within `ROBOT_TIMEOUT`, 1 second. A server without an oracle
answers iteration 0 with the same alert five times and iteration 1 with nothing, so testssl.sh makes ten
connections and waits five seconds; testssl.go makes the same ones. Which suites it offers (the AES ones or
all) follows from the model, where testssl.sh spends a handshake or two finding out.

The lab is `rlab.sh` in the scratch directory: `robotsrv` sends a real ServerHello, the lab's RSA certificate
and ServerHelloDone, decrypts the ClientKeyExchange and answers as an oracle or not. Both builds:

| Server | testssl.sh --robot and testssl.go | Connections |
|---|---|---|
| no oracle | "not vulnerable" | 10 |
| handshake_failure at once for bad padding | "VULNERABLE, but the attack would take too long" (tests 1 to 3 answer alike) | 4 |
| only a wrong version answered differently | "VULNERABLE, but the attack would take too long" | 5 |
| bad padding closes the connection | "VULNERABLE, but the attack would take too long" | 4 |
| bad padding gets no answer | "VULNERABLE" | 2 |

The server decrypted the same five paddings, in the same order, from testssl.sh and from testssl.go. V4 and
V5, OpenSSL's s_servers with RSA key transport, are "not vulnerable" in both.

### Winshock (run_winshock)

Only a `Server: Microsoft-HTTPAPI/2.0` banner on a server the cipher and curve checks didn't decide needs a
connection: testssl.sh then runs `http_get $NODE`, `curl -s -A "$UA_STD" -o file`, so plain HTTP to port 80
of the host name, and greps the saved file for a `Server:` line. curl saves the body only, without
following a redirect, so the Server header of port 80 doesn't count and almost every server is "not
vulnerable"; testssl.go makes the same request with the same headers (User-Agent, `Accept: */*`, no
Accept-Encoding).

The lab is `wssrv` on its own Docker network `wslab` (`wsrun.sh` runs testssl.sh there, port 80 of the Mac
being taken): TLS 1.2 only, AES-CBC with P-256 and P-384, the http.sys banner, and on port 80 a page with
a line in its body. The four servers' full reports are identical in both builds, testssl.sh to testssl.go:

| Line in the page on port 80 | Finding |
|---|---|
| `Server: Microsoft-IIS/8.5` | CRITICAL "probably vulnerable (NOT OK)  - check patches locally to confirm" |
| `server:   Microsoft-IIS/8.0 beta` | CRITICAL "likely vulnerable (NOT OK)  - check patches locally to confirm" |
| `Hello` | OK "not vulnerable" |
| (nothing listens on port 80) | OK "not vulnerable" |

The two spaces come from `$check_patches`, which begins with one; only the OK findings carry the CVE and
CWE.

## Whole reports (testssl-go)

`ccrun.sh` in the scratch directory scans all 26 lab servers (labs 1 to 18, the client simulation lab and the
protolab) with Cert Chief's options (`-e DAYS2WARN1=14 -e DAYS2WARN2=7
--jsonfile-pretty --htmlfile --overwrite --assume-http --openssl-timeout 20 --user-agent … --nodns none
--hints --ip 127.0.0.1 host:port`, and no `--quiet` or `--warnings`): testssl.sh in the image pinned by
digest (amd64 for 1.0.2-bad, arm64 for 3.5.9), then testssl-go with the same arguments and
`--openssl-build`. `cmd/reportdiff` compares the two reports of each server: every scan result field and
every section, finding by finding in order, only the text of `HTTP_clock_skew` and `HTTP_headerTime` left
out.

| Servers | 1.0.2-bad | 3.5.9 |
|---|---|---|
| labs 1 to 18, client simulation lab 0 to 2, protolab 2 and 4 (TLS 1.0 only) | identical (23) | identical (23) |
| protolab 0 (QUIC server), protolab 1 (TLS 1.1 only, with a QUIC server) | QUIC only | QUIC only |
| protolab 3 (128-suite proxy) | identical (2026-12-15) | identical (2026-12-15) |

- **Protolab 0:** testssl.sh in Docker can't reach the QUIC server (UDP doesn't cross Docker's host network,
  see above). testssl-go, run natively, gets "offered", as native testssl.sh does.
- **Protolab 1 and 4 (TLS 1.1/1.0-only):** identical since 2026-12-09, when the TLS 1.2 handshake code learned
  TLS 1.0 and 1.1 (`internal/probe/tls12.go`: TLS 1.0's MD5/SHA-1 PRF and transcript hash, the version in
  record headers and MACs, TLS 1.0's IV chain, which also runs through the server's unopened Finished, and
  the 3DES suites) and ticketbleed took testssl.sh's `tls_proto` (the highest protocol offered). Checked
  against a fresh testssl.sh run, since `cert_expirationStatus` counts days: protolab 4 identical, protolab
  1 differs only in QUIC. All other servers unchanged with both builds.
- **Protolab 3:** identical since 2026-12-15, against fresh testssl.sh runs (see "The 128 cipher limit").
- **testssl.sh 3bb3be22** (2026-12-20): an s_server with an EC and an RSA certificate and ALPN h2, spdy/3.1
  and http/1.1, scanned with Cert Chief's options by 3bb3be22's testssl.sh (mounted over the image's) and
  testssl-go: identical reports with both builds (`ALPN` "spdy/3.1, http/1.1", `DNS_CAArecord` "check
  skipped as instructed" for both certificates), and HTML pages that differ only in testssl-go's banner.

Scan times, 4 scans at a time against s_servers that serve one connection at a time:

| | testssl.sh, median | testssl-go, median | testssl-go, CPU |
|---|---|---|---|
| 1.0.2-bad (amd64 image, emulated) | 81.5 s | 10 s | about 0.15 s |
| 3.5.9 (arm64 image) | 55.5 s | 10 s | about 0.15 s |

testssl-go's time is waiting, not CPU: on lab 6 everything up to the service takes under a second, QUIC
3 s (QUIC_WAIT, with no QUIC server) and the vulnerability probes 10 s. Which of those probes' waits could be
shortened without changing a result is for later.

## HTML pages (testssl-go --htmlfile)

`ccrun.sh` passes `--htmlfile` too, so each lab server has testssl.sh's page next to its report.
`internal/htmlreport`'s `TestCorpus` renders pages from reports and counts how many of testssl.sh's lines the
rendered page has (`TESTSSL_HTML_PAGES`, colon-separated directories of `X.html` with `X.json` next to it or in
`TESTSSL_CORPUS`; `-htmldiff=N` lists the most frequent missing and extra lines, `-htmlsection` limits the
count to one section, `-htmlout` writes the rendered pages). It renders with the testssl.sh banner
(`Options.AsTestsslSh`), so only the content is compared.

- 52 lab pages (26 servers, both builds): 10 identical but for the Start clock (testssl.sh prints it after its
  pre-checks, the report has the earlier start), the others differ in at most a few lines the JSON doesn't
  keep (renegotiation attempts, ticketbleed's reason, the "inconclusive" cipher order note).
  `testdata/lab-C1-1.0.2-bad` and `testdata/lab-P0-3.5.9` are the golden test (`TestRenderLab`).
- 352 production pages with their reports: 99.65% of the lines identical; see docs/PLAN.md (milestone 3) for
  what's left.
- testssl-go itself on the client simulation lab (1.0.2-bad, 2026-12-08): its pages and testssl.sh's differ
  only in the banner, the clocks, the hostname in "on …", and on two servers the renegotiation line.

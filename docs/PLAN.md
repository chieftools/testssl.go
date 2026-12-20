# Plan

## Goal

Produce the same report as testssl.sh 3.3dev for Cert Chief's scans, with:

- **Few connections.** Every fact about a server is measured once; findings are derived from facts.
- **Little CPU.** One process, handshakes in Go, no forks. The network has to be the bottleneck.
- **One static binary** (`CGO_ENABLED=0`). Helper binaries are allowed but so far none are needed.

## Why: what testssl.sh costs today (measured 2026-12-06)

- **CPU:** a production scan uses about 47 s of CPU (median, with about 8 scans running at once). 59% of
  that is kernel time, spent creating processes: one client simulation handshake starts about 168 processes.
  The same scan on an idle machine takes 27.6 s.
- **Connections:** one default scan opens about 235 connections. Before the `--connect-timeout` fix it was 351,
  117 of them empty TCP pre-checks.
- **Expected for testssl.go:** under 1 s of CPU and roughly 45–75 connections per scan. Cert Chief's ~4.5k
  scans a day would drop from about 59 CPU-hours to under 1.

## What Cert Chief's data says

From 462k scans of 2,847 IPs (Sep–Dec 2026) and 2,379 full 3.3dev reports:

- **Little variety.** 90 distinct protocol+cipher configurations, and the top 10 cover 79% of servers. The
  median server supports 6 cipher/protocol combinations, the maximum is 48.
- **No legacy vulnerabilities.** No server had SSLv2, SSLv3, Heartbleed, CCS, ROBOT, DROWN, FREAK, LOGJAM or
  RC4. Most vulnerability findings follow from the protocol and cipher list without extra connections. Those
  code paths can't be validated with production data, so they need lab targets.
- **Stable results.** For the same domain and IP the grade changed in 0.26% of consecutive scans. About two
  thirds of rescans are identical in every finding, once timestamp-like IDs are ignored.
- **Flaky checks in testssl.sh.** A single failed TLS 1.3 probe anywhere in a scan adds the "TLS 1.3 is not
  supported" warning (A+ becomes A-) even when TLS 1.3 works. This explains most of the A+/A- flapping in the
  scan histories. About 3% of scans contain a connection problem finding.

## Architecture

```
probe  ->  model  ->  derive  ->  report (testssl.sh JSON)
```

- **probe:** the only part that talks to the network.
  - **Hello probes:** its own TLS record layer, for probes that only need the ServerHello (most of them).
  - **TLS 1.3 decryption:** like testssl.sh, the probe decrypts the server's TLS 1.3 handshake with
    testssl.sh's static key shares, for certificates and the CertificateVerify (`internal/probe/tls13.go`).
  - **Client simulation handshakes:** `utls` may replay the recorded client hellos where real handshakes
    are needed.
  - **Legacy:** `zcrypto` for SSLv3, export ciphers and lenient x509 parsing.
  - **Post-quantum:** stdlib `crypto/mlkem` for X25519MLKEM768.
  - **Scheduling:** one scheduler per target, with a connection budget, a minimum delay between connections
    (like testssl.sh's `--connect-delay`) and retries with backoff, so one failed connection doesn't change
    the result.
- **model:** [`internal/model`](../internal/model). Facts only, no findings.
- **derive:** one package per report section, pure functions of the model, tested against the corpus.
- **report:** [`internal/report`](../internal/report). It has to write sections incrementally as testssl.sh
  does, because Cert Chief parses the pretty JSON while the scan runs.

## Connection budget for a typical server

These are estimates, to be replaced by measurements once the probe engine exists.

| Area | testssl.sh | testssl.go | How |
|---|---|---|---|
| Protocols, ciphers and order | ~50–170 | ~18–140 | measured in the lab (docs/lab.md): one handshake per suite found, two rejected hellos per protocol, and the protocols come from the same hellos; one or two hellos for the order. A server with the corpus median of 6 suites needs about 18 |
| Groups and signature algorithms | ~30–100 | ~15–40 | measured in the lab: the same tests as testssl.sh's run_fs with as many connections, minus run_fs's second enumeration of the forward secret ciphers |
| Certificates, resumption, no-SNI, HTTP | ~25 | ~9–26 | measured in the lab: certificates take the same handshakes as testssl.sh (7–14), minus its SSLv3 retries; the other server defaults (extensions, ticket, resumption, early data, compression, client auth, TLS time) 1–8 more, as most facts come from handshakes made anyway. The HTTP request takes 1 connection where testssl.sh takes 3 (service detection, then run_http_header's background and foreground request) and a 4th for HPKP's chain |
| Protocol answers, drafts, pretest, NPN, ALPN, QUIC | ~20 | ~8–11 | measured in the lab: run_protocols' hellos for the protocols not offered and its two TLS 1.3 draft hellos, as testssl.sh; NPN from the pretest's reply where testssl.sh asks s_client again; ALPN by elimination, one handshake per protocol the server selects and one more, where testssl.sh makes 13 |
| Vulnerabilities | ~30 | ~5–7 | measured on the corpus: 7.3 probes per server (`vulns.Needs`), the other checks follow from the model. Both renegotiation checks share one connection, where testssl.sh makes two |
| Client simulation | 33 | ~5–17 | measured on the corpus and in the lab: one replayed hello per distinct offer of suites, and per distinct offer of groups the server's replies so far don't decide; 9.4 on average, see below |
| **Total** | **~235** | **~60–95** | |

## Client simulation

testssl.sh replays the recorded ClientHello of each of the 33 current clients of `client-simulation.txt` and
shows what the server picked. A first attempt predicted every client from the model; against the corpus that
got 97.6% of the clients right, but only 72% of the reports, because the model doesn't say how a server picks
the TLS 1.3 suite or the group (BoringSSL-style servers pick AES-128 over a client's AES-256 preference,
others rank P-384 above P-256, and so on).

`clientsim.Simulate` replays instead, but no more hellos than it needs. A server picks the suite from the
suites the client offers and the group from the groups it offers, independently, so a client's suite can
come from any replayed client offering the same suites (as a set where the server has its own order), and
its group from any offering the same groups. On top of that it learns from the replies how the server ranks
groups, and predicts a group only where that is certain. A few clients always speak for themselves (see
docs/lab.md). With testssl.sh's answers standing in for the server, every section of the corpus comes out
as testssl.sh wrote it, except five flaky testssl.sh scans, with 9.4 handshakes per server instead of 33; the
labs are identical with both builds.

## Quirks of testssl.sh found so far

Each is ported faithfully, with a comment where it lives:

- The "No AEAD ciphers offered" grade cap can't trigger: none of the cipher lists it tests contains "AEAD".
- The DH group size never changes the key exchange score: `set_key_str_score` has no case for "DHE".
- The "64 bit block ciphers with TLS 1.1" (SWEET32) cap is only set with `--ssl-native`, never with sockets.
- `determine_cert_compression` and the TLS 1.3 detection in `determine_optimal_sockets_params` set the TLS 1.3
  warning on any failed handshake.
- Winshock's shortcut for servers with the encrypt-then-mac or max fragment length extension can't trigger: it
  matches the extension names against entries like `max fragment length/#1`.
- BEAST writes no finding at all for a server that offers SSLv3 or TLS 1.0 without CBC ciphers, and doesn't
  count TLS 1.3 as a "higher protocol" that mitigates it.
- LOGJAM-common_primes is the only place the DH group of TLS 1.2 is reported. It can differ from `DH_groups`,
  which lists the RFC 7919 groups the server supports (often only with TLS 1.3).
- The TLS 1.3-only text of CRIME reads "TLS 1.3eonly" (typo kept, the report has to match).
- run_fs counts no 3DES cipher as forward secret (it excludes RFC names containing "DES"), and its signature
  algorithm finding for TLS 1.2 or 1.3 is CRITICAL with an empty list when the probe found nothing.
- From e0c0a665 to 3bb3be22, certificate_info never queried CAA records: the lookup was guarded by a test of
  `$tmp`, an integer local that is always 0 there, and `DNS_CAArecord` always read "not checked IP address
  scan, no domain to query". 3bb3be22 (testssl.sh #3285) sets `tmp` from the URI again, so with `--nodns
  none` a URI with letters gets "check skipped as instructed" once more.
- `cert_caIssuers` can't say "selfsigned": it compares the issuer CN with the CN from `get_cn_from_cert`,
  which ends in a space.
- `cert_extlifeSpan`'s 825 day rule can't be reached, the 398 day rule before it already matches.
- Without TLS 1.3 the certificate compression finding has the ID `cert_compression`, with TLS 1.3
  `certificate_compression`.
- "usual for EC certificates" (no certificate without SNI) depends on the signature algorithm of the
  certificate, not on its key.
- The issuer CN of an intermediate in `intermediate_cert_chain` is read from the 7 lines after "Issuer:" in
  OpenSSL's text output, which reach into the subject when the issuer name has fewer than 3 parts.
- testssl.sh finds the cipher suites its OpenSSL supports with `s_client` and the others with its own
  hello, which offers other groups (ffdhe2048 among them). The key exchange shown for a suite depends on the
  hello that found it, so it depends on the OpenSSL of the testssl.sh image: its bundled 1.0.2-bad on x86_64,
  as in production, the system's 3.5.9 on arm64. See docs/lab.md, "Two OpenSSL builds".
- testssl.sh decides the cipher order once for TLS 1.3 and once for all protocols below, with two hellos
  each; when the server has a single suite in common with them, both picks are the same, which counts as a
  server order.
- run_fs enumerates the forward secret ciphers again, although run_server_preference just listed them.
  Its curve test with TLS 1.3 enabled passes `-no_ssl2`, which `s_client_options` removes for OpenSSL
  3.5, and an empty cipher list makes s_client fall back to its default list at the default security
  level.
- get_server_certificate retries the last protocol of its loop without status_request when no protocol
  answered, even one it knows is off (an SSLv3 hello to a TLS 1.2 server). Which TLS 1.3 certificate types
  go through s_client depends on the signature algorithms of the image's OpenSSL, matched by substring
  ("rsa" includes the rsa_pss_pss algorithms).
- TLS_TIME is set by any ServerHello testssl.sh's parser reads, TLS 1.3 included: the guard
  `[[ "$TLS_DIFFTIME_SET" || "$DEBUG" ]]` tests non-empty strings ("false", "0"), so it is always true. tls_time's
  own hellos are skipped once TLS_TIME is set, and the time is compared with a random from much earlier in the
  scan. A TLS 1.3-only server therefore gets "random" or an offset, never "None returned".
- With TLS 1.3, `clientAuth` says "optional" even when the server requires a certificate: s_client finishes
  the handshake before the server rejects it. With 1.0.2-bad, whose s_client stops at TLS 1.2, the same server
  is "required".
- On a TLS 1.3-only host run_server_preference never gets its second cipher (`cipher2`), so without a TLS 1.3
  server order the TLS 1.3 suites are listed by strength and there is no `cipher_order-tls1_3`.
- run_logjam makes its own handshake with all DH suites when run_fs left `DH_GROUP_OFFERED` empty, which it
  does when the server has RFC 7919 groups only for TLS 1.3: LOGJAM-common_primes then names the group of
  that TLS 1.2 key ("RFC3526/Oakley Group 14").
- With 1.0.2-bad, `determine_optimal_proto` switches to OPENSSL2 (3.5.9) for a host that appears to support
  TLS 1.3 only, when every s_client attempt failed. 9 old corpus reports did; the lab's TLS 1.3-only servers
  don't trigger it and no recent report did, so testssl.go doesn't switch (yet).
- Session resumption by ticket says "not supported" without a ticket lifetime before it looks at client
  authentication; with a lifetime and required client authentication it says the check couldn't be performed.
- `TLS_EXTENSIONS` includes what s_client prints from the HelloRetryRequest, the CertificateRequest
  (`signature algorithms/#13`, `certificate authorities/#47`) and the NewSessionTicket (`early_data/#42`),
  under OpenSSL's names ("psk", "unknown" for signature_algorithms_cert). The ticket lifetime hint of 0 that
  crypto/tls sends with TLS 1.2 is not printed, so such servers have "no -- no lifetime advertised".
- testssl.sh's own hello leaves out NPN when the extra extensions include ALPN.
- check_revocation_ocsp judges a stapled response only when some root store verified the chain and the
  server sent the issuer's certificate; without that there is no `cert_ocspRevoked` at all.
- The cipher categories file SSLv2's DES-CBC3-MD5 under LOW and only DES-CBC3-SHA under 3DES, and the
  OBSOLETED list loses 8 ciphers on servers with the 128 cipher limit bug (`SERVER_SIZE_LIMIT_BUG`).
- The 128 cipher limit pretest is sent even when TLS 1.2's support is unknown, and testssl.sh offers such
  a server at most 128 suites at a time anyway (`ciphers_by_strength` to any server); run_beast and
  run_server_defaults change their lists for it. With 3.5.9 `TLS_CIPHER_OSSL_SUPPORTED` comes from
  `openssl ciphers -s`, without PSK and SRP suites, which its s_client doesn't send.
- The HTTP header checks (`internal/headers`):
  - HSTS: `max-age=0` and an empty or quoted-away value are "misconfiguration, specified not a number for
    max-age"; the "disabled" branch can't be reached.
  - Status: a status line without a reason phrase keeps its `\r` ("Unexpected 200 @ '/'"); the redirect test
    `=~ 20` also matches 202 and 520. Location and WWW-Authenticate are found case-sensitively.
  - Date: only `Date:` and `date:` lines count; two of them are joined, which GNU date can't parse, so the
    clock skew becomes the age minus the local time. An Age that isn't a number counts as 0.
  - `cookie_httponly`'s text uses the secure count; the NetScaler test `^[NSC_]` takes every cookie whose name
    starts with N, S, C or _; the F5 loop stops at the first cookie without a value, and its `IFS='=' read`
    strips one trailing `=` only from a single-word value.
  - The reverse proxy banners are joined without a separator, and `^X-OWA-Version^` can never match.
  - HPKP compares pins without their base64 padding, and names the last intermediate's issuer as the CA.

- run_renego, client-initiated renegotiation:
  - Without HTTP, two `RENEGOTIATING` lines mean "VULNERABLE", even when the server closed on the second.
  - A first handshake that fails is "not vulnerable, mitigated" (disconnect after 0/10) for HTTP, and so is
    a server that closes before the first `R`.
  - The verdict comes from a shell loop racing s_client; a loaded machine gets timeouts and wrong counts.
    testssl.go follows the unloaded outcome (docs/lab.md).

- run_ticketbleed: the fixed hello is malformed for any ticket but one of 194 bytes, and printf drops it
  for tickets of 8 mod 16 bytes or, with 1.0.2, ending in a space or NUL (docs/lab.md). The "test failed"
  finding quotes testssl.sh's `$LINENO` (`ticketbleedLine`, checked against upstream/testssl.sh). An alert
  after a ServerHello gives two findings, of which testssl.go keeps "not vulnerable".

- run_robot compares the answers as lowercase hex cut at the first letter (`${resp%%[!0-9A-F]*}`), so
  alerts 0x2a and 0x2f look the same. With the default `ROBOT_TIMEOUT=1` its timeout adjustment (elapsed
  time below -1 s) and its rerun with 8 seconds can't happen. Tests 1 to 3 answering alike makes a strong
  oracle "weakly vulnerable".

- run_protocols:
  - TLS 1.1 downgraded is CRITICAL "TLSv1.1 is not offered, and downgraded to a weaker protocol", the only
    finding of the section that starts with the protocol's name.
  - Its TLS 1.3 draft loops ask again for as long as the server answers; one that picks a version it wasn't
    offered would make them repeat for ever. testssl.go stops there.
- sub_quic tests `[[ "$has_https_rr_h3" ]]`, which is true for "false", so a QUIC handshake ending without a
  certificate is always LOW "… but contradicts HTTPS DNS RR entry". OpenSSL's QUIC client ignores ICMP port
  unreachable, so a closed UDP port takes the full 3 seconds and is "not offered".
- run_alpn keeps a protocol when the s_client output ends with it (`== *"$proto"`).
- The serverPreferences cipher_order texts changed in 78ecf53b ("NOT a server cipher order configured");
  older reports are upgraded by `oracle.Upgrade`.

- HTML page quirks the renderer copies: out_row_aligned_max_width breaks a line whose first word fills the
  width after the space ("${text#* }" counts it), so the line keeps the space and the next one loses its
  first character; `${SHOW_EACH_C:+  %-0s}` adds two spaces after each IANA name in the cipher rows, since
  SHOW_EACH_C is the non-empty string "false"; the TLS extensions line is never wrapped (its `'{\"'`
  pattern never matches); fileout turns `"` into `'` and newlines into spaces, so the page undoes that
  where it can (JSON header values, CRL and OCSP lists). run_cookie_flags writes the secure count in the
  HttpOnly finding unless all cookies are HttpOnly, so the page's HttpOnly count is unknown then.
  Production's pages (not the lab's, with the same image) drop a wrapped list's last entry when its final
  chunk is exactly 50 characters; the JSON keeps it, and so does testssl.go's page.
- run_winshock's look past http.sys greps the body curl saved from port 80 for `^Server:`, not the headers,
  so it all but always says "not vulnerable". Its CRITICAL findings have two spaces before "- check
  patches" and no CVE or CWE.

## Milestones

1. **Derive layer, offline (in progress).** Rating done (99.87% of the corpus). Vulnerabilities done (99.58%,
   the rest are old reports and broken scans): 21 checks, of which on average 7.3 need a probe; `vulns.Needs`
   tells the probe engine which. Cipher categories done (100%, no probe needed; the rating's export cap now
   comes from them). Forward secrecy done (99.43% of the reports of the current 3.3dev; the rating's FS cap
   now comes from it). Server defaults done (99.62% of the reports of the current 3.3dev): certificate
   findings are derived from the certificates themselves, chain of trust included, against the root stores
   testssl.sh ships. The rating's certificate caps and key score, and DROWN's RSA fingerprint, come from
   the same code (`serverdefaults.Rating`), so the model holds only the certificates as sent and the
   revocation lookups. Client simulation from replayed hellos (below). Next: the probe engine.
2. **Probe engine** against lab targets (in progress, see docs/lab.md). Protocols (SSLv2 to TLS 1.3), cipher
   suites per protocol with their key exchange, and the cipher order are done, identical to testssl.sh on
   three lab servers. The rest of `run_fs` is done too (curves, KEMs, RFC 7919 groups, signature
   algorithms, with TLS 1.3 handshake decryption), identical on five. Certificates too (all key types,
   chains, OCSP staples, SCTs, the certificate without SNI, the TLS 1.3 session ticket), identical on
   seven. The rest of the server defaults too (TLS extensions, tickets, resumption by ticket and ID with
   TLS 1.2 and 1.3, early data, certificate compression, client authentication, TLS time), identical on
   eighteen. The HTTP request too (service detection and every finding of `headerResponse`, over TLS 1.3
   and TLS 1.2, in one connection), identical on 52 crafted answers. All of it for both OpenSSL builds
   testssl.sh runs with (production's 1.0.2-bad and 3.5.9, `internal/ossl`), identical on the eighteen labs
   with each. Next: the vulnerability probes (done: heartbleed, CCS, CRIME, BREACH, fallback, opossum,
   LOGJAM's own handshake, both renegotiation checks in one connection, ticketbleed, ROBOT, winshock's
   request to port 80). The pretest, protocols (with NPN, ALPN and QUIC) and serverPreferences sections are
   derived from the model (100% of the corpus) and measured (`Scan.Protocols`, `Scan.QUIC`), identical on
   the eighteen labs and five more for downgrades, NPN, ALPN, QUIC and the 128-suite limit, with each build.
   Client simulation too (`Scan.ClientSim`, 9.4 replayed hellos per server instead of 33), identical on the
   corpus and on 26 labs with each build. TLS 1.0 and 1.1 handshakes are
   completed too (TLS 1.0's PRF, its chained CBC IVs, and 3DES, which such servers often pick), so servers
   that top out there get the HTTP request, resumption, renegotiation and ticketbleed like the others.
   Servers with the 128 cipher limit too (2026-12-15): once a long hello goes unanswered and the pretest
   fails, `Ciphers` offers the suites in bundles of at most 128 as testssl.sh does, and the certificate and
   BEAST lists follow testssl.sh's (docs/lab.md, "The 128 cipher limit"). Known gap: SSLv3 handshakes,
   which aren't completed. No server of the corpus tops out below TLS 1.2.
3. **Report writer** with incremental sections, and a `testssl-go` command with the flags Cert Chief uses
   (including the `DAYS2WARN1=14 DAYS2WARN2=7` environment, `serverdefaults.Options`). Done:
   `report.Writer` writes testssl.sh's pretty JSON byte for byte (all 233 lab reports decode and encode to
   the same bytes), each section as soon as it's final, so Cert Chief's streaming parser works unchanged.
   `internal/scan` runs the probes in the order their facts are needed: the service finding comes first in
   the report and needs the HTTP request, which needs to know about client authentication, so the first
   sections appear after the server defaults are measured. `cmd/testssl-go` takes Cert Chief's options and
   refuses others. With those options, its reports and testssl.sh's are identical on 24 of the 26 lab
   servers with each build (`cmd/reportdiff`), the TLS 1.0- and TLS 1.1-only servers included since
   2026-12-09 and the 128-suite proxy since 2026-12-15; the other two differ only in QUIC, a lab artifact (docs/lab.md; whole lab rerun 2026-12-15). The rating's vulnerability facts now come from the vulnerability findings in both the
   oracle and the scan (`rating.Facts`). A scan testssl-go can't do like testssl.sh ends with fatal()'s
   `scanProblem` FATAL and "Scan interrupted", and without a scan result once the error comes before the
   first section, so a consumer that reads only the report sees an unfinished scan (testssl.sh's exit
   status is 8 to 11 for complete scans, testssl-go's 0).
   The HTML report (`internal/htmlreport`) is testssl.sh's page, its screen output in HTML, rendered from the
   JSON report alone, so it can never say something the JSON doesn't (decided 2026-12-08: in testssl.go,
   rather than in Cert Chief or dropped). Its banner names testssl.go, its version, and the testssl.sh
   version and commit it is based on; the JSON's `"version"` says the same (`upstream.ReportVersion`). On
   the lab its pages match testssl.sh's line for line apart from the banner, the clock and two details the
   JSON lacks; on 352 production pages 99.65% of the lines match. The rest is information the JSON doesn't
   keep: the target of a redirect, how many renegotiations a server allowed, why ticketbleed is not
   vulnerable, the "inconclusive" cipher order note, the temporary file of a failed HTTP request, the
   HttpOnly count (below), and production pages' dropped last list entry (below).
4. **Shadow mode** (in progress, docs/shadow.md): for a share of Cert Chief's scans, scan the same IP
   address again with the testssl.go image and the same options, and compare the pairs per finding ID with
   `reportdiff -pairs`, with testssl.sh's texts upgraded (`oracle.Upgrade`) and the texts that change
   between two scans ignored. The image is published to GHCR on every commit; next: collect pairs.
5. **Switch** Cert Chief to testssl.go, keeping testssl.sh as a fallback.

## Decisions still open

- **Cheap rescans.** Reuse the previous model when a fingerprint of about 6 probes, the certificates and the
  headers is unchanged, with a full scan at least daily.
- **How strict to be about testssl.sh's flakiness.** testssl.go measures carefully and retries, so where
  testssl.sh's result was caused by a failed probe, testssl.go will differ, deliberately.

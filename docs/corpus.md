# The corpus

The corpus is a directory of testssl.sh JSON reports of real servers. It is the test oracle for everything
testssl.go derives from its server model: for each report, `internal/oracle` rebuilds the model from the
findings, testssl.go computes the findings again, and the result has to equal what testssl.sh wrote. The
oracle reads only measured facts. Everything about a certificate is derived again from the certificate
itself (the `cert` and `intermediate_cert` findings hold the PEM), so the rating check also tests the
certificate code: key size, signature, chain of trust, expiry and name match.

Any directory of testssl.sh 3.3dev JSON reports (`--jsonfile-pretty`) works; the latest scan per IP address
makes a useful set. Ours are reports of scans that Cert Chief, the TLS monitoring service testssl.go was
written for, made of real servers. **Reports of real servers never go in this repository, an issue or a pull
request.** Keep them on your own machine, e.g. in `corpus/` (git ignored).

## What the corpus of 2026-12-06 showed

2,811 reports, 2,379 of them from 3.3dev (the rest are 3.2.5 from IPs not scanned since the switch).

The scanner's testssl.sh image follows 3.3dev, so older reports were made by older 3.3dev commits. `-since 2026-12-04`
compares only reports from after the last upstream change that matters here (e86b7844, see below).

| Check | All 3.3dev reports | Since 2026-12-04 |
|---|---|---|
| Rating section (`-section rating`) | 2,375 of 2,379 (99.83%) | 1,057 of 1,059 (99.81%) |
| Cipher categories (`-section ciphers`) | 2,379 of 2,379 (100%) | 1,059 of 1,059 (100%) |
| Forward secrecy (`-section fs`) | 2,197 of 2,379 (92.35%) | 1,053 of 1,059 (99.43%) |
| Server defaults (`-section serverdefaults`) | 1,059 of 2,379 (44.5%), 2,364 (99.37%) without two older-version changes | 1,055 of 1,059 (99.62%) |
| Vulnerabilities section (`-section vulns`) | 2,369 of 2,379 (99.58%) | 1,057 of 1,059 (99.81%) |
| Pretest and protocols, NPN, ALPN and QUIC included (`-section protocols`) | 2,379 of 2,379 (100%) | 1,059 of 1,059 (100%) |
| Server preferences (`-section preferences`) | 2,379 of 2,379 (100%), with the wording change of 78ecf53b upgraded | 1,059 of 1,059 (100%) |
| Client simulations, replayed with the report's answers (`-section clientsim`) | 1,058 of 1,063 with key exchanges (99.53%), 9.39 handshakes each | 1,054 of 1,059 (99.53%), 9.40 handshakes each |

Client simulations: the 5 differences are scans in which testssl.sh's own results were flaky (`TLS1_3:
unexpected results` or a failed connection, while the client simulations got TLS 1.3; one client without a
connection among others with the same offer). Older 3.3dev commits didn't show the key exchange, so their
reports can't stand in for a server and are left out.

Of the 4 rating differences, 3 are TLS 1.3 grade warnings or protocol scores caused by a failed probe in
testssl.sh that leaves no trace in the report, see the comments in `internal/oracle`. The fourth is a broken
scan: it reports no forward secrecy although it lists FS ciphers, and testssl.go derives the FS cap from
the ciphers.

Forward secrecy: before upstream commit e86b7844 (2026-12-03) testssl.sh left out `FS_KEMs` and an empty
`FS_ECDHE_curves` for servers without KEMs or curves, which accounts for 172 of the 182 differences over all
reports. The rest, and the 6 differences since 2026-12-04: TLS 1.3 detection that failed in testssl.sh
("TLS1_3: unexpected results", the FS check then still finds TLS 1.3 ciphers), load balancers whose
backends answer the cipher enumeration and the FS check differently, and the broken scan from above.

Server defaults: older 3.3dev commits had no `TLS_misses_extension_23` (added in 52ffa956) and still ran
the CAA lookup (`DNS_CAArecord` "check skipped as instructed", since Cert Chief passes `--nodns none`); the
lookup was dead from e0c0a665 to 3bb3be22, see docs/PLAN.md. Those two account for 1,305 of the 1,320
differences over all reports, counted while testssl.go followed 3bec969. Since it follows 3bb3be22, which runs
the lookup again, it's the other way round: reports of e0c0a665 to 3bb3be22 differ in `DNS_CAArecord` for
every URI with letters. The other 15: 7 broken scans that are off in other sections too (OCSP stapling that
testssl.sh itself calls "not sure what's going on here", no early_data finding), 4 servers with failed TLS
1.3 detection in testssl.sh (certificate compression probed although TLS 1.3 counted as not offered), 2
expiry counts a day apart (testssl.go takes the report's start time as "now"), 1 Java store older than
upstream's (the CA stores change too) and 1 scan problem whose cause the report doesn't show. The history
sample matches on 296 of 297 scans apart from the two older-version changes.

Some texts changed in testssl.sh without findings being added or dropped: "extended master secret" became
"extended main secret" (bbee7f08, RFC 9846), the certificate PEM was escaped twice between 45b12961 and
ecd4e791, and the wildcard ID was `cert_trust <hostCert#N>_wildcard` before 36e5d3df. `oracle.Upgrade`
rewrites old reports to the current texts before comparing (`internal/oracle/drift.go`).

The report doesn't contain the certificate the server sends without SNI, only its CN and what cert_trust
says about it. The oracle makes up its names to fit that evidence (`noSNICert`); the probe engine will
measure them.

The 10 vulnerability differences: 8 reports of TLS 1.3-only servers were made by a 3.3dev from before
upstream commit 5b2a36cc, which wrote other texts for them; 2 are scans that failed half way (no certificate
retrieved, protocol detection that contradicts itself). On the 297 scans of the history sample 296 match;
the other one is a LUCKY13 probe of testssl.sh that failed although the server offers CBC ciphers.

The cipher categories match on all 2,379 reports. In the history sample one scan differs: testssl.sh's
cipher enumeration failed there (no cipher listed at all), yet it reported strong FS ciphers as offered.

The vulnerability checks need 7.3 probes per server on average (`-section vulns` prints them). The rest of
the 21 checks is decided from the model: BREACH and opossum (both HTTP) on every server, CCS, CRIME and the
two renegotiation checks on all but TLS 1.3-only servers, Ticketbleed on 89% (session tickets), the
TLS_FALLBACK_SCSV probe on 23% (servers with a protocol below TLS 1.2), ROBOT on 19% (RSA key transport).

## The corpus of 2026-12-15

A new copy, after the old one was lost: 2,801 reports (2,452 of them 3.3dev), 1,286 since 2026-12-04, and
360 HTML pages of scans since 2026-12-08. Since 2026-12-04:

| Check | Identical |
|---|---|
| Rating | 1,285 of 1,286 (99.92%) |
| Cipher categories | 1,286 of 1,286 (100%) |
| Forward secrecy | 1,282 of 1,286 (99.69%) |
| Server defaults | 1,285 of 1,286 (99.92%) |
| Vulnerabilities | 1,286 of 1,286 (100%) |
| Pretest and protocols | 1,285 of 1,286 (99.92%) |
| Server preferences | 1,286 of 1,286 (100%) |
| Client simulations | 1,281 of 1,286 (99.61%) |
| HTML pages (`TESTSSL_HTML_PAGES`) | 90,266 of 90,602 lines (99.63%) |

The differences are of the kinds above: four addresses of one anycast load balancer where testssl.sh's TLS 1.3
detection failed (forward secrecy and client simulations), a TLS 1.3 grade warning from a failed probe, an
expiry count a day apart, and one new kind: a report without a `TLS1_1` finding at all. `run_protocols`
writes none when `tls_sockets` returns a code it has no case for (`*)`, "unexpected value") or 7 with
sockets, so a failed TLS 1.1 probe leaves the protocol out of the JSON.

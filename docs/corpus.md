# The corpus

The corpus is a directory of testssl.sh JSON reports of real servers. It is the test oracle for everything
testssl.go derives from its server model: for each report, `internal/oracle` rebuilds the model from the
findings, testssl.go computes the findings again, and the result has to equal what testssl.sh wrote.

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
| Rating section (`-section rating`) | 2,375 of 2,379 (99.83%) | 1,058 of 1,059 (99.91%) |
| Cipher categories (`-section ciphers`) | 2,379 of 2,379 (100%) | 1,059 of 1,059 (100%) |
| Forward secrecy (`-section fs`) | 2,197 of 2,379 (92.35%) | 1,053 of 1,059 (99.43%) |
| Vulnerabilities section (`-section vulns`) | 2,369 of 2,379 (99.58%) | 1,057 of 1,059 (99.81%) |
| Client simulations, per client (`-section clientsim`) | 76,637 of 78,507 (97.6%) | |

Of the 4 rating differences, 3 are TLS 1.3 grade warnings or protocol scores caused by a failed probe in
testssl.sh that leaves no trace in the report, see the comments in `internal/oracle`. The fourth is a broken
scan: it reports no forward secrecy although it lists FS ciphers, and testssl.go derives the FS cap from
the ciphers.

Forward secrecy: before upstream commit e86b7844 (2026-12-03) testssl.sh left out `FS_KEMs` and an empty
`FS_ECDHE_curves` for servers without KEMs or curves, which accounts for 172 of the 182 differences over all
reports. The rest, and the 6 differences since 2026-12-04: TLS 1.3 detection that failed in testssl.sh
("TLS1_3: unexpected results", the FS check then still finds TLS 1.3 ciphers), load balancers whose
backends answer the cipher enumeration and the FS check differently, and the broken scan from above.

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

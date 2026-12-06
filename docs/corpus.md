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

| Check | Identical to testssl.sh |
|---|---|
| Rating section (`-section rating`) | 2,376 of 2,379 (99.87%) |
| Cipher categories (`-section ciphers`) | 2,379 of 2,379 (100%) |
| Vulnerabilities section (`-section vulns`) | 2,369 of 2,379 (99.58%) |
| Client simulations, per client (`-section clientsim`) | 76,637 of 78,507 (97.6%) |

The 3 rating differences are TLS 1.3 grade warnings caused by a failed probe in testssl.sh that leaves no
trace in the report, see the comments in `internal/oracle`.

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

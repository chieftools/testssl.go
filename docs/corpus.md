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
| Client simulations, per client (`-section clientsim`) | 76,637 of 78,507 (97.6%) |

The 3 rating differences are TLS 1.3 grade warnings caused by a failed probe in testssl.sh that leaves no
trace in the report, see the comments in `internal/oracle`.

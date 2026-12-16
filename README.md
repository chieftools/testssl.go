# testssl.go

A Go reimplementation of [testssl.sh](https://github.com/testssl/testssl.sh) for Cert Chief. It aims to produce
the same JSON report as testssl.sh 3.3dev while using as few connections and as little CPU as possible: one
static binary in which the network, not the CPU, is the bottleneck.

**Status:** `testssl-go` scans a server and writes testssl.sh's JSON report (`--jsonfile-pretty`), byte
for byte in the same format, with the options Cert Chief passes. On the lab servers its reports are
identical to testssl.sh 3.3dev's with both OpenSSL builds (see [docs/lab.md](docs/lab.md)), 5 to 8 times
faster there, with about 0.15 s of CPU per scan (testssl.sh: 47 s median in production). Every section is
also derived from real testssl.sh reports and checked against Cert Chief's corpus
([docs/corpus.md](docs/corpus.md)). Not done yet: servers that only speak SSLv3 (testssl-go ends with a
`scanProblem` there). See [docs/PLAN.md](docs/PLAN.md).

`--htmlfile` writes testssl.sh's HTML page (its screen output, colors included), rendered from the JSON report
alone (`internal/htmlreport`). The banner names testssl.go and the testssl.sh version and commit it is based on;
the rest matches testssl.sh's pages line for line on the lab, and 99.65% of the lines of 352 production pages
(the rest is information the JSON doesn't keep, like the target of a redirect). The JSON report's `"version"`
carries the same: `3.3dev 3bec969 testssl.go <version>`, testssl.sh's own "VERSION GIT_REL_SHORT" of the
emulated commit, then testssl.go's version.

```sh
go build ./cmd/testssl-go
DAYS2WARN1=14 DAYS2WARN2=7 ./testssl-go --jsonfile-pretty out.json --htmlfile out.html --overwrite \
    --assume-http --openssl-timeout 20 --user-agent 'Example/1.0' --nodns none --hints \
    --ip 192.0.2.1 example.com:443
```

The `Dockerfile` builds an image of the static binary (about 12 MB) for Cert Chief's shadow mode, see
[docs/shadow.md](docs/shadow.md).

testssl-go makes no DNS queries, so `--nodns none` and `--ip` are required. `--openssl-build 3.5.9`
reproduces the image's OpenSSL 3.5.9 instead of the bundled 1.0.2-bad. Other testssl.sh options are refused.

## How it works

testssl.sh runs its checks one after another, and many of them measure the same facts again: the cipher list,
the protocols, the server's key exchange. testssl.go works differently:

1. **Probe**: measure every fact about the server once (protocols, ciphers and their order, groups, signature
   algorithms, extensions, certificates, session behaviour, HTTP response) into a [model](internal/model).
2. **Derive**: compute every finding of the report from the model. This part is pure Go without network access,
   so it can be tested against thousands of stored testssl.sh reports.
3. **Write**: produce testssl.sh's JSON, so Cert Chief and other consumers need no changes.

See [docs/PLAN.md](docs/PLAN.md) for the plan, the measurements behind it and the connection budget.

## Staying in sync with testssl.sh

- [`upstream/etc`](upstream/etc) holds testssl.sh's data files byte for byte, from the commit in
  [`upstream/COMMIT`](upstream/COMMIT): cipher mapping, client handshakes, curves, DH primes, CA stores.
- [`upstream/testssl.sh`](upstream/testssl.sh) is the script of the same commit. It isn't run or embedded:
  `go generate ./...` extracts the cipher lists and tables of the checks (cipher categories, forward secrecy,
  vulnerabilities) from it
  (`internal/*/lists_gen.go`), so an upstream change to a list shows up as a diff.
- The derive code is checked against real testssl.sh reports with `cmd/corpuscheck` and the corpus tests, see
  [docs/corpus.md](docs/corpus.md). Places where testssl.sh behaves differently than its code reads are documented
  where they are ported (search for "testssl.sh" in the comments).

## Layout

| Path | What |
|---|---|
| `upstream/` | testssl.sh's `etc/` data files (embedded) and the script itself (source of generated lists) |
| `internal/report` | reading and writing the testssl.sh JSON report, byte for byte like testssl.sh |
| `internal/ciphers` | `cipher-mapping.txt` |
| `internal/model` | what is known about a server |
| `internal/rating` | the rating section, port of `run_rating` and the grade caps |
| `internal/cipherlists` | the cipher categories section (`cipherlist_*`), port of `run_cipherlists` |
| `internal/fs` | the forward secrecy section (`FS*`, `DH_groups`), port of `run_fs`'s reporting |
| `internal/serverdefaults` | the server defaults section: session handling, client auth, and everything `certificate_info` says about each certificate, chain of trust included |
| `internal/vulns` | the vulnerabilities section, and which of its checks need a probe |
| `internal/headers` | the service detection and the HTTP header section (`headerResponse`), from the raw answer to one request |
| `internal/clientsim` | `client-simulation.txt`, ClientHello parsing, and which clients' hellos to replay: the others follow from those that offered the same (the browserSimulations section) |
| `internal/probe` | the network side: testssl.sh's and OpenSSL 3.5.9's ClientHellos, the reply parser, TLS 1.3 decryption with testssl.sh's static keys, a Dialer with delay and retries, and the scans |
| `internal/testcert` | test tooling: a CA and the certificates it issues |
| `internal/oracle` | test tooling: rebuild a model from a testssl.sh report, and upgrade old reports to current texts (`drift.go`) |
| `internal/scan` | a whole scan: the probes in the order their facts are needed, each section as soon as it's final |
| `cmd/testssl-go` | the command: Cert Chief's testssl.sh options, the report written as the scan goes |
| `cmd/reportdiff` | compare two reports section by section, for the lab, or a directory of shadow mode pairs per finding ID ([docs/shadow.md](docs/shadow.md)) |
| `cmd/corpuscheck` | compare derived findings with a directory of real reports |
| `cmd/probecheck` | scan a lab server and compare the model with a testssl.sh report of it |
| `cmd/hellolog` | lab proxy: counts connections and logs every ClientHello |
| `cmd/genlists` | generate Go from the cipher lists in `upstream/testssl.sh` |

## Development

```sh
go test ./...
TESTSSL_CORPUS=/path/to/reports go test ./internal/... -run Corpus -v
go run ./cmd/corpuscheck -dir /path/to/reports -section rating
go run ./cmd/corpuscheck -dir /path/to/reports -section ciphers
go run ./cmd/corpuscheck -dir /path/to/reports -section fs -since 2026-12-04
go run ./cmd/corpuscheck -dir /path/to/reports -section serverdefaults -since 2026-12-04
go run ./cmd/corpuscheck -dir /path/to/reports -section vulns
go run ./cmd/corpuscheck -dir /path/to/reports -section clientsim
```

## License

GPLv2, like testssl.sh: testssl.go ports testssl.sh's logic and embeds its data files. The client simulation
data comes from Qualys SSL Labs under CC BY 3.0 US, see the header of `upstream/etc/client-simulation.txt`.

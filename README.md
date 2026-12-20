# testssl.go

A Go translation of [testssl.sh](https://github.com/testssl/testssl.sh), the TLS/SSL server scanner by Dirk
Wetter and contributors. testssl-go scans a server and writes the same JSON report and HTML page as testssl.sh
3.3dev, with far fewer connections and a fraction of the CPU: one static binary, no OpenSSL, no forks.

> [!IMPORTANT]
> testssl.go is not part of the testssl.sh project, and the testssl.sh project neither made nor endorses it.
> Report problems with testssl-go [here](https://github.com/chieftools/testssl.go/issues), not to testssl.sh.
> All credit for what is tested, and how, goes to testssl.sh's authors: see [Credits and license](#credits-and-license).

It was written for [Cert Chief](https://cert.chief.app), which runs testssl.sh for its TLS checks and needs
exactly testssl.sh's results, at a lower cost.

**Status:** testssl-go covers testssl.sh's default run with one set of options (below). On our lab servers its
reports are identical to testssl.sh 3.3dev's with both OpenSSL builds testssl.sh's image uses (see
[docs/lab.md](docs/lab.md)), 5 to 8 times faster there, with about 0.15 s of CPU per scan (testssl.sh: 47 s
median in production). Every section is also derived from real testssl.sh reports and checked against them
([docs/corpus.md](docs/corpus.md)). Not done yet: servers that only speak SSLv3 (testssl-go ends with a
`scanProblem` there). See [docs/PLAN.md](docs/PLAN.md).

## Usage

```sh
docker run --rm -v "$PWD:/output" -e DAYS2WARN1=14 -e DAYS2WARN2=7 ghcr.io/chieftools/testssl.go:latest \
    --jsonfile-pretty /output/out.json --htmlfile /output/out.html --overwrite --assume-http \
    --openssl-timeout 20 --nodns none --hints --ip 192.0.2.1 example.com:443
```

The image is built from every commit to `main`: `latest` follows `main`, `sha-<commit>` stays on one commit,
and release tags `vX.Y.Z` get `X.Y.Z` and `X.Y`. It holds only the static binary (about 12 MB, `FROM scratch`)
and runs as an unprivileged user; mount a directory that user can write to. Every
[release](https://github.com/chieftools/testssl.go/releases) also has the binary for Linux and macOS (amd64 and
arm64), with SHA256SUMS and build provenance (`gh attestation verify <file> --repo chieftools/testssl.go`). To
build it yourself: `go install go.chief.tools/testssl.go/cmd/testssl-go@latest`, or `docker build .`.

testssl-go takes testssl.sh's options for that one run and refuses all others, so nothing silently scans
differently: `--jsonfile-pretty`, `--htmlfile`, `--overwrite`, `--assume-http`, `--hints`, `--openssl-timeout`,
`--socket-timeout`, `--connect-timeout`, `--user-agent`, `--ip`, `-4`, `-6` and `--nodns none` (testssl-go
makes no DNS queries, so `--nodns none` and `--ip` are required), with `DAYS2WARN1` and `DAYS2WARN2` from the
environment. `--openssl-build 3.5.9` reproduces testssl.sh with the image's OpenSSL 3.5.9 (as on arm64) instead
of the bundled 1.0.2-bad (as on amd64).

The JSON report's `"version"` is `3.3dev 3bb3be2 testssl.go <version>`: testssl.sh's version and commit that
testssl-go follows, then its own. The HTML page's banner names both too; the rest of the page is testssl.sh's
screen output, rendered from the JSON report alone (`internal/htmlreport`).

## How it works

testssl.sh runs its checks one after another, and many of them measure the same facts again: the cipher list,
the protocols, the server's key exchange. testssl.go works differently:

1. **Probe**: measure every fact about the server once (protocols, ciphers and their order, groups, signature
   algorithms, extensions, certificates, session behaviour, HTTP response) into a [model](internal/model),
   with the same ClientHellos testssl.sh and its OpenSSL send.
2. **Derive**: compute every finding of the report from the model, as testssl.sh's code does. This part is
   pure Go without network access, so it can be tested against thousands of stored testssl.sh reports.
3. **Write**: produce testssl.sh's JSON, byte for byte in the same format, so its consumers need no changes.

See [docs/PLAN.md](docs/PLAN.md) for the plan, the measurements behind it and the connection budget.

## Staying in sync with testssl.sh

- [`upstream/`](upstream) holds testssl.sh's files unchanged, from the commit in
  [`upstream/COMMIT`](upstream/COMMIT): the script, [`CREDITS.md`](upstream/CREDITS.md), and the data files
  testssl-go embeds from `etc/` (cipher mapping, client handshakes, curves, DH primes, CA stores).
- [`bin/sync-upstream.sh`](bin/sync-upstream.sh) copies them from a testssl.sh commit and regenerates
  the cipher lists that `cmd/genlists` extracts from the script (`internal/*/lists_gen.go`), so an upstream
  change to a list shows up as a diff. CI runs it for the commit in `upstream/COMMIT` and fails if anything
  in `upstream/` differs from testssl.sh's files. (It is a copy rather than a git submodule because the Go
  tool doesn't fetch submodules, and `go install` needs the embedded files.)
- The derive code is checked against real testssl.sh reports with `cmd/corpuscheck` and the corpus tests, see
  [docs/corpus.md](docs/corpus.md). Places where testssl.sh behaves differently than its code reads are documented
  where they are ported (search for "testssl.sh" in the comments).

## Layout

| Path | What |
|---|---|
| `upstream/` | testssl.sh's files (the data files are embedded; the script is the source of generated lists) |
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
| `internal/htmlreport` | testssl.sh's HTML page, rendered from the JSON report |
| `internal/testcert` | test tooling: a CA and the certificates it issues |
| `internal/oracle` | test tooling: rebuild a model from a testssl.sh report, and upgrade old reports to current texts (`drift.go`) |
| `internal/scan` | a whole scan: the probes in the order their facts are needed, each section as soon as it's final |
| `cmd/testssl-go` | the command |
| `cmd/reportdiff` | compare two reports section by section, for the lab, or a directory of shadow mode pairs per finding ID ([docs/shadow.md](docs/shadow.md)) |
| `cmd/corpuscheck` | compare derived findings with a directory of real reports |
| `cmd/probecheck` | scan a lab server and compare the model with a testssl.sh report of it |
| `cmd/hellolog` | lab proxy: counts connections and logs every ClientHello |
| `cmd/genlists` | generate Go from the cipher lists in `upstream/testssl.sh` |
| `bin/sync-upstream.sh` | update `upstream/` from a testssl.sh commit |
| `bin/release.sh` | release a version: changelog, signed tag, push |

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

The corpus is not in this repository: it is reports of real servers. The lab ([docs/lab.md](docs/lab.md))
uses only servers we run ourselves. Only scan servers you are allowed to scan.

## Releases

Changes go in the Unreleased section of [CHANGELOG.md](CHANGELOG.md). `bin/release.sh X.Y.Z` moves them under
the version, commits, and creates the signed tag `vX.Y.Z` (`--push` pushes `main` and the tag). The tag
publishes the GitHub release with its changelog section as notes and the binaries
(`.github/workflows/release.yml`), and the image tags `X.Y.Z` and `X.Y` (`.github/workflows/ci.yml`).

## Security vulnerabilities

Report vulnerabilities privately through
[GitHub Security Advisories](https://github.com/chieftools/testssl.go/security/advisories/new), see
[SECURITY.md](.github/SECURITY.md). testssl.go does not currently run a bug bounty program.

## Credits and license

testssl.go is a translation of [testssl.sh](https://github.com/testssl/testssl.sh) into Go: its checks, the
order and texts of its findings, its rating and its report formats are testssl.sh's. testssl.sh is
copyright 2007 to today Dirk Wetter, with major contributions from David Cooper and many others; see
[`upstream/CREDITS.md`](upstream/CREDITS.md) and testssl.sh's git history. testssl.go started from testssl.sh
3.3dev in December 2026 and follows commit
[3bb3be2](https://github.com/testssl/testssl.sh/commit/3bb3be2266c5248f6e5b5f179c603fa0c5885268); the
changes made since then are this repository's git history. The Go code is copyright 2026 the testssl.go
authors.

Like testssl.sh, testssl.go is licensed under the GNU General Public License version 2 only
([`LICENSE`](LICENSE)). `upstream/` holds testssl.sh's own files, unchanged and under its license.

Also included, through testssl.sh:

- The client simulation data (`upstream/etc/client-simulation.txt`) comes from Qualys SSL Labs under
  [CC BY 3.0 US](https://creativecommons.org/licenses/by/3.0/us/), see the header of that file.
- The NetScaler cookie decoding (`internal/headers`) follows testssl.sh's, which is taken from
  [catalyst256/Netscaler-Cookie-Decryptor](https://github.com/catalyst256/Netscaler-Cookie-Decryptor) (GPLv2).
- The CA stores in `upstream/etc` are testssl.sh's copies of the Mozilla, Apple, Microsoft, Java and Linux
  trust stores.

testssl-go uses [quic-go](https://github.com/quic-go/quic-go) (MIT) and the Go project's
[golang.org/x/crypto](https://pkg.go.dev/golang.org/x/crypto) (BSD-3-Clause).

# Shadow mode

The lab shows that testssl.go measures like testssl.sh on servers we built, and the corpus shows that it
derives the same findings from what testssl.sh measured. Shadow mode checks both on real servers: for a share
of the scans testssl.sh makes, scan the same IP address again with testssl-go, with the same options, and
keep both reports. Nothing changes for whoever uses the results: those stay testssl.sh's.

Every shadow scan is a second scan of the same server a few minutes after the first. testssl-go makes far
fewer connections than testssl.sh, but keep the share small, and only scan servers you are allowed to scan.

## Running testssl-go next to testssl.sh

The `Dockerfile` builds the static binary into an image of its own (`FROM scratch`, about 12 MB), as an
unprivileged user like testssl.sh's. Build it from a clean checkout of a commit: the binary keeps the VCS
revision, which the report's `"version"` and the HTML banner show (a dirty tree adds `+dirty` or `-dirty`).

```sh
docker buildx build --platform linux/amd64,linux/arm64 -t ghcr.io/chieftools/testssl.go:$(git rev-parse --short=12 HEAD) --push .
```

The image takes testssl.sh's options, so a shadow scan can use the same `docker run` command with only the
image swapped. Pin it by digest, like testssl.sh's.

testssl-go defaults to the bundled OpenSSL 1.0.2-bad that testssl.sh's image uses on amd64. On arm64
testssl.sh's image uses OpenSSL 3.5.9 instead, and testssl-go follows that only with `--openssl-build 3.5.9`,
so compare scans of the same platform or pass the option on arm64.

## Comparing

Put each pair in one directory as `X.sh.json` (testssl.sh's report) and `X.go.json` (testssl-go's), where `X`
is any name, and compare them all:

```sh
go run ./cmd/reportdiff -pairs /path/to/pairs
```

It prints how many pairs are identical and, per section and finding ID, how many pairs differ there, with
examples (`-examples N`). testssl.sh's report is first upgraded to the texts of the testssl.sh commit
testssl.go follows (`oracle.Upgrade`), so reports of a somewhat older 3.3dev still compare. The texts of
findings that change between two scans minutes apart are not compared, only their severity:
`HTTP_clock_skew`, `HTTP_headerTime`, `HTTP_headerAge`, `TLS_timestamp` and `cert_expirationStatus`
(`-volatile` to change the list).

Expect differences that aren't testssl.go's: servers behind load balancers whose backends differ, a server
that changed between the two scans, and testssl.sh's own failed probes (docs/corpus.md lists the kinds the
corpus showed, like `TLS1_3: unexpected results`). A difference that comes back for the same server in
several pairs is the one to look at, in the lab.

Between 3.3dev commits some texts changed that `oracle.Upgrade` doesn't rewrite: the name of the
SLH-DSA-SHA2-256f signature (upstream 21df2151) and, in the HTML page only, the last entry of a list that
ends exactly at the line width (a0b4207a). Pairs made with a testssl.sh from before those commits differ
there.

The reports are scans of real servers: keep them on your own machine, never in this repository.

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
uses a fixed random and fixed key shares), `OpenSSLHello` builds what OpenSSL 3.5.9's s_client sends, and
`openssl-3.5.9-ciphers.txt` lists the suites that OpenSSL supports. `TestHellosMatchTestssl` compares both
with hellos captured from testssl.sh (`internal/probe/testdata/hellos.txt`).

**When Cert Chief's testssl.sh image gets a different OpenSSL, these have to follow:** capture new hellos with
the proxy, regenerate the cipher list (the command is in its header), and compare.

# SPDX-License-Identifier: GPL-2.0-only
#
# testssl-go in an image of its own: the static binary, its license and testssl.sh's credits, nothing else.
# CI publishes it to ghcr.io/chieftools/testssl.go (.github/workflows/ci.yml). The build keeps the VCS revision,
# which the report's "version" and the HTML banner show, so build from a clean checkout of a commit.
#
#	docker build -t testssl-go .
#	docker run --rm -v "$PWD:/output" testssl-go --jsonfile-pretty /output/r.json --ip 192.0.2.1 --nodns none example.com:443
#
# The build stage runs on the build machine and cross-compiles, so a multi-arch build needs no emulation.
FROM --platform=$BUILDPLATFORM golang:1.27.4 AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags='-s -w' -o /testssl-go ./cmd/testssl-go

FROM scratch
LABEL org.opencontainers.image.title="testssl.go" \
      org.opencontainers.image.description="A Go translation of testssl.sh that writes the same JSON and HTML reports. Not affiliated with the testssl.sh project." \
      org.opencontainers.image.source="https://github.com/chieftools/testssl.go" \
      org.opencontainers.image.licenses="GPL-2.0-only"
COPY --from=build /src/LICENSE /src/README.md /src/upstream/CREDITS.md /usr/share/doc/testssl.go/
COPY --from=build /testssl-go /testssl-go
# testssl.sh's image runs as an unprivileged user too: the output directory has to be writable for it
USER 65534:65534
ENTRYPOINT ["/testssl-go"]

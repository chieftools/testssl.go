# testssl-go in an image of its own, for Cert Chief (docs/shadow.md): the static binary and nothing else.
# The build keeps the VCS revision, which the report's "version" and the HTML banner show, so build from a
# clean checkout of a commit.
#
#	docker build -t testssl-go .
#	docker run --rm -v "$PWD:/output" testssl-go --jsonfile-pretty /output/r.json --ip 192.0.2.1 --nodns none example.com:443
# The build stage runs on the build machine and cross-compiles, so a multi-arch build needs no emulation
FROM --platform=$BUILDPLATFORM golang:1.27.4 AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags='-s -w' -o /testssl-go ./cmd/testssl-go

FROM scratch
COPY --from=build /testssl-go /testssl-go
# testssl.sh's image runs as an unprivileged user too, Cert Chief makes the output directory world-writable
USER 65534:65534
ENTRYPOINT ["/testssl-go"]

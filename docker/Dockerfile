# Saker Sync Server. Build from the repository root:
#   docker build -f docker/Dockerfile -t saker-sync .
# Multi-stage: a static, reproducible (-trimpath) binary on distroless, as a
# non-root user, with nothing else in the image.

# Base images are pinned by digest (multi-platform index digests, resolved
# 2026-12-14). To update: look up the new digest for the tag and change both.
FROM --platform=$BUILDPLATFORM golang:1.27@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=0.1.0
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -buildvcs=false -ldflags="-s -w -buildid= -X main.version=${VERSION}" \
    -o /out/saker-sync ./cmd/saker-sync
# The data folder, owned by the distroless "nonroot" user (65532).
RUN mkdir -p /out/data && chown 65532:65532 /out/data && chmod 700 /out/data

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/saker-sync /usr/local/bin/saker-sync
COPY --from=build --chown=65532:65532 /out/data /data
USER 65532:65532
# SAKER_SYNC_CONTAINER makes the admin pages answer only loopback until
# SAKER_SYNC_ADMIN_NETWORKS is set, since container networks can rewrite
# client addresses.
ENV SAKER_SYNC_DATA=/data \
    SAKER_SYNC_ADDR=:8443 \
    SAKER_SYNC_CONTAINER=1
VOLUME ["/data"]
EXPOSE 8443
# The program checks itself; the image has no shell or curl.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/saker-sync", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/saker-sync"]
CMD ["serve"]

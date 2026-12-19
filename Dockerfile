# syntax=docker/dockerfile:1.7
#
# Qtreexo node image (Bridge or Validator — chosen at runtime via `start --mode`).
#
#   docker build -t qtreexo:local .
#   docker run --rm qtreexo:local --help
#
# Runtime base: distroless `cc` (glibc + libgcc + CA certs only — no shell, no package
# manager, non-root uid 65532). The binary links only libc/libm/libgcc_s (TLS is rustls,
# no OpenSSL). Builder and runtime are both Debian 12 so the glibc ABI (2.36) matches.
# Container healthchecks use the built-in `qtreexo healthcheck` (no curl needed).
# Debug a running container with `docker debug`, or swap the tag for `debug-nonroot`
# (adds busybox) temporarily.

FROM rust:1-bookworm AS builder
WORKDIR /src
COPY . .
# `build.rs` compiles the .proto with `protox` (pure Rust): no `protoc` needed.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked --bin blockchain \
 && install -Dm755 target/release/blockchain /out/qtreexo \
 && install -d -m 0750 -o 65532 -g 65532 /out/data

# gcr.io/distroless/cc-debian12:nonroot (multi-arch index), pinned for reproducibility.
# Bump: curl -sI -H 'Accept: application/vnd.oci.image.index.v1+json' \
#   https://gcr.io/v2/distroless/cc-debian12/manifests/nonroot | grep -i digest
FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
COPY --from=builder /out/qtreexo /usr/local/bin/qtreexo
COPY --from=builder --chown=65532:65532 /out/data /data

USER 65532:65532
WORKDIR /data
VOLUME ["/data"]
# P2P (TCP + QUIC-v1/UDP), REST, gRPC, Prometheus.
EXPOSE 9001/tcp 9001/udp 8080/tcp 50051/tcp 9090/tcp
# The node shuts down gracefully on SIGINT and SIGTERM.
STOPSIGNAL SIGTERM
# No baked-in HEALTHCHECK: the REST port is optional (`--rpc-listen`), so the probe is
# declared where it is known, e.g. docker-compose:
#   test: ["CMD", "/usr/local/bin/qtreexo", "healthcheck", "--url", "http://127.0.0.1:8080/health"]
ENTRYPOINT ["/usr/local/bin/qtreexo"]
CMD ["--help"]

# syntax=docker/dockerfile:1.7
# Multi-stage build: compile with Rust, ship on distroless (no shell, non-root).
# Choose modules at build time: --build-arg FEATURES="ldaps,metrics" (empty = LDAP only).
ARG RUST_IMAGE=docker.io/library/rust:1.99-slim-trixie@sha256:f6c4a35d21dbb3c89d7a8d056c193e94fc09037f2b58dd858b09c39a47dd02d7
ARG RUNTIME_IMAGE=gcr.io/distroless/cc-debian13:nonroot@sha256:29ee70762214fe8190cea04ef1c0a84a8365879e047ce8f911ae5a5ab2355fa2
# BIN=build (default) compiles here. CI uses BIN=prebuilt: it builds each platform's binary natively
# (no QEMU) and passes them in as bins/<TARGETPLATFORM>/talaan; the compile stage is then skipped.
ARG BIN=build

FROM ${RUST_IMAGE} AS build
ARG FEATURES="ldaps,api,scim,metrics,webhooks,otlp,replica,gateway,raft,web,mcp,legacy-hashes"
ARG TARGETPLATFORM
WORKDIR /src
COPY . .
# Multi-arch builds run in parallel: lock the shared download cache, and keep a separate
# build cache per platform so amd64 and arm64 artifacts never mix.
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/src/target,id=talaan-target-${TARGETPLATFORM} \
    cargo build --release --locked --no-default-features --features "${FEATURES}" \
 && install -D target/release/talaan /out/talaan

FROM scratch AS bin-prebuilt
ARG TARGETPLATFORM
COPY bins/${TARGETPLATFORM}/talaan /out/talaan

FROM build AS bin-build

FROM bin-${BIN} AS bin

FROM ${RUNTIME_IMAGE}
LABEL org.opencontainers.image.title="talaan" \
      org.opencontainers.image.description="Lightweight LDAPv3 + SCIM directory with a full change history" \
      org.opencontainers.image.source="https://github.com/talaan-dev/talaan" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=bin --chmod=0755 /out/talaan /usr/local/bin/talaan
# The default data_dir: a config file's data_dir, or TALAAN_DATA_DIR, still wins.
ENV TALAAN_DEFAULT_DATA_DIR=/var/lib/talaan
VOLUME ["/var/lib/talaan"]
EXPOSE 3389 3636 8080
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/talaan"]
CMD ["serve"]

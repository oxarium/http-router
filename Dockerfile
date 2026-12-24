# syntax=docker/dockerfile:1
#
# Static musl binary (mimalloc allocator) on an empty `scratch` image, running
# as an unprivileged user. Base images are pinned by digest; dependencies are
# locked (`--locked`) and cached in their own layer with cargo-chef.

ARG CHEF_IMAGE=lukemathwalker/cargo-chef:latest-rust-1.100.1-alpine@sha256:315132933502dc191eeb673883ed3d8ea89828d03f614c60b4fd7c1044c24620

FROM ${CHEF_IMAGE} AS chef
WORKDIR /build

FROM chef AS planner
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS builder
ENV CARGO_TERM_COLOR=never \
    CARGO_INCREMENTAL=0
COPY --from=planner /build/recipe.json recipe.json
# Empty for a release. `alloc-trace` builds the diagnostics image (Cargo.toml), with symbols.
ARG FEATURES=""
# Dependencies only: this layer is reused until Cargo.toml/Cargo.lock change.
RUN if [ -n "$FEATURES" ]; then export CARGO_PROFILE_RELEASE_STRIP=false CARGO_PROFILE_RELEASE_DEBUG=1; set -- --features "$FEATURES"; fi \
 && cargo chef cook --release --locked --recipe-path recipe.json --package oxarium-http-router "$@"
COPY . .
RUN if [ -n "$FEATURES" ]; then export CARGO_PROFILE_RELEASE_STRIP=false CARGO_PROFILE_RELEASE_DEBUG=1; set -- --features "$FEATURES"; fi \
 && cargo build --release --locked --package oxarium-http-router --bin oxarium-http-router "$@" \
 && mkdir -p /out \
 && cp target/release/oxarium-http-router /out/oxarium-http-router

FROM scratch
COPY --from=builder /out/oxarium-http-router /oxarium-http-router
COPY LICENSE THIRD-PARTY-NOTICES.md /
# Unprivileged. Binding 443 and 80 as this user needs CAP_NET_BIND_SERVICE
# in the ambient set (or `net.ipv4.ip_unprivileged_port_start=0`); see
# README.md, "What the node agent must provide".
USER 65532:65532
ENV OXARIUM_HTTP_ROUTER_LOG_FORMAT=json
# 443: `https` listener (advertise address). 80: `http` listener (advertise
# address) and `internal` listener (overlay address). 9480: health
# (loopback). The agent runs the router with host networking.
EXPOSE 443 80
HEALTHCHECK --interval=10s --timeout=5s --start-period=10s --retries=3 CMD ["/oxarium-http-router", "healthcheck"]
ENTRYPOINT ["/oxarium-http-router"]
CMD ["serve"]

ARG IMAGE=rust:trixie
ARG HOST_INFO_IMAGE=harbor.v0l.io/lnvps/lnvps-host-info:latest

# --- chef base: toolchain deps + cargo-chef, shared by every service ---
FROM $IMAGE AS chef
RUN apt update && apt -y install protobuf-compiler libvirt-dev libva-dev pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/*
# Prebuilt cargo-chef binary via cargo-binstall: avoids a multi-minute
# from-source compile of cargo-chef on every cold cache.
RUN curl -L --proto '=https' --tlsv1.2 -sSf https://raw.githubusercontent.com/cargo-bins/cargo-binstall/main/install-from-binstall-release.sh | bash \
    && cargo binstall -y --locked cargo-chef
WORKDIR /app/src
COPY rust-toolchain.toml .
RUN rustup toolchain install

# --- planner: produce a dependency recipe from the manifests only ---
FROM chef AS planner
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

# --- build: cook workspace deps once (cached layer), compile ALL bins once ---
FROM chef AS build
COPY --from=planner /app/src/recipe.json recipe.json
# lnvps_node depends on lnvps_host_util by path, and that crate is deliberately
# outside this workspace (it ships as a standalone per-arch operator tool with
# its own lockfile and Docker context). cargo-chef builds its skeleton from
# workspace members only, so the path dependency is absent when cooking and
# resolution fails before a single crate compiles. Copying it in first is
# enough; it is small and changes rarely, so the cost to layer caching is
# negligible.
COPY lnvps_host_util lnvps_host_util
# `libvirt` carries the LibVirt and marketplace-node host clients. Cook it in
# as well, so virt/libvirt-sys are cached with the rest of the deps rather than
# recompiled on every build.
RUN cargo chef cook --release --recipe-path recipe.json --features lnvps_api/libvirt
COPY . .
# Without `libvirt`, `get_host_client` has no arm for `VmHostKind::MarketplaceNode`
# and every operation on a marketplace host fails with "Unknown host config
# marketplace_node". Per-package spelling: the other four packages have no such
# feature, so a bare `--features libvirt` is rejected.
RUN cargo build --release --locked --bins \
      --features lnvps_api/libvirt \
      -p lnvps_api -p lnvps_api_admin -p lnvps_operator -p lnvps_nostr -p lnvps_agent \
    && mkdir -p /out \
    && cp target/release/lnvps_api target/release/fix_lnurlp_topups target/release/scruple_check \
          target/release/lnvps_api_admin target/release/lnvps_operator \
          target/release/lnvps_nostr target/release/lnvps_agent /out/

# --- crane: fetch pre-built host-info binaries for the api image ---
# Pinned: the image is ko-built and upstream moved the binary from
# /ko-app/crane to /crane, which broke every build here the moment it was
# published. A tag we bump deliberately beats :latest changing layout under us.
#
# The move happened *after* v0.22.0, so the pinned image still keeps the binary
# at /ko-app/crane. Copying /crane here failed for months without anyone
# noticing: the stage was served from the gha build cache on every run, and only
# surfaced once that cache entry was evicted. Bumping the pin means checking
# this path again — `crane export <image> - | tar t | grep crane`.
FROM gcr.io/go-containerregistry/crane:v0.22.0 AS crane-bin
FROM debian:trixie-slim AS crane
RUN apt update && apt install -y ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=crane-bin /ko-app/crane /usr/local/bin/crane

ARG HOST_INFO_IMAGE
ARG REGISTRY_USER
RUN --mount=type=secret,id=registry_pass,required=true --mount=type=tmpfs,target=/root/.docker \
    crane auth login harbor.v0l.io -u "${REGISTRY_USER}" --password-stdin < /run/secrets/registry_pass \
    && crane export --platform linux/amd64 ${HOST_INFO_IMAGE} - | tar -xf - -C /tmp app/lnvps-host-info \
    && mv /tmp/app/lnvps-host-info /lnvps-host-info-amd64
RUN --mount=type=secret,id=registry_pass,required=true --mount=type=tmpfs,target=/root/.docker \
    crane auth login harbor.v0l.io -u "${REGISTRY_USER}" --password-stdin < /run/secrets/registry_pass \
    && crane export --platform linux/arm64 ${HOST_INFO_IMAGE} - | tar -xf - -C /tmp app/lnvps-host-info \
    && mv /tmp/app/lnvps-host-info /lnvps-host-info-arm64

# --- shared runtime base ---
FROM debian:trixie-slim AS runtime
WORKDIR /app
RUN apt update && \
    apt install -y ca-certificates libssl3 && \
    rm -rf /var/lib/apt/lists/*

# --- per-service images (buildx bake targets, one per published image) ---
FROM runtime AS lnvps-api
# The binary links libvirt.so.0 once the `libvirt` feature is on. The runtime
# base has no libvirt, so without this the image builds and then cannot start.
RUN apt update && apt install -y libvirt0 && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/lnvps_api /out/fix_lnurlp_topups /out/scruple_check ./bin/
COPY --from=crane /lnvps-host-info-amd64 ./bin/lnvps-host-info
COPY --from=crane /lnvps-host-info-arm64 ./bin/lnvps-host-info-arm64
ENTRYPOINT ["./bin/lnvps_api"]

FROM runtime AS lnvps-api-admin
COPY --from=build /out/lnvps_api_admin ./bin/
ENTRYPOINT ["./bin/lnvps_api_admin"]

FROM runtime AS lnvps-operator
COPY --from=build /out/lnvps_operator ./bin/
# The operator holds a Kubernetes token, the database DSN and the field
# encryption key, and writes nothing to its own filesystem.
USER 65534:65534
ENTRYPOINT ["./bin/lnvps_operator"]

FROM runtime AS lnvps-nostr
COPY --from=build /out/lnvps_nostr ./bin/
ENTRYPOINT ["./bin/lnvps_nostr"]

FROM runtime AS lnvps-agent
# lnvps_agent calls `get_host_client` (agent/db/vms.rs) and so links libvirt too.
RUN apt update && apt install -y libvirt0 && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/lnvps_agent ./bin/
ENTRYPOINT ["./bin/lnvps_agent"]

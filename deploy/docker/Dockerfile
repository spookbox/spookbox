# syntax=docker/dockerfile:1.7
# Hardened multi-stage image for Spookbox gateway & CLI.
#
# Default build compiles the lean cloud-only gateway (`cloud,server`, no local hypervisor).
# For self-hosted Linux KVM containers (`/dev/kvm`), pass:
#   --build-arg SPOOKBOX_FEATURES=local,cloud,server

# Stage 1: Build spookbox-protocol.wasm and TypeScript bindings via pinned wasm-bindgen.
FROM docker.io/library/rust:1.100.0-slim-bookworm@sha256:bb875b0f8ce726053e259034848c471840e96bfe591fd52556178ae9a05e6126 AS wasm-builder

ARG TARGETARCH
WORKDIR /src

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        python3 \
    && rm -rf /var/lib/apt/lists/* \
    && rustup target add wasm32-unknown-unknown

COPY .github/scripts/install_ci_tools.py .github/scripts/install_ci_tools.py

RUN --mount=type=secret,id=extra_ca \
    set -eu; \
    CA_FILE="/etc/ssl/certs/ca-certificates.crt"; \
    if [ -s /run/secrets/extra_ca ]; then \
        cat /etc/ssl/certs/ca-certificates.crt /run/secrets/extra_ca > /tmp/build-ca.crt; \
        CA_FILE="/tmp/build-ca.crt"; \
    fi; \
    export SSL_CERT_FILE="${CA_FILE}" CARGO_HTTP_CAINFO="${CA_FILE}"; \
    if [ "${TARGETARCH:-amd64}" = "amd64" ]; then \
        python3 .github/scripts/install_ci_tools.py --dest /usr/local/bin wasm-bindgen; \
    else \
        cargo install --locked wasm-bindgen-cli --version 0.2.130 --root /usr/local; \
    fi; \
    rm -f /tmp/build-ca.crt

COPY Cargo.toml Cargo.lock ./
COPY .cargo/ .cargo/
COPY crates/ crates/
COPY scripts/build_protocol_wasm.py scripts/build_protocol_wasm.py

RUN --mount=type=secret,id=extra_ca \
    --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/target \
    set -eu; \
    CA_FILE="/etc/ssl/certs/ca-certificates.crt"; \
    if [ -s /run/secrets/extra_ca ]; then \
        cat /etc/ssl/certs/ca-certificates.crt /run/secrets/extra_ca > /tmp/build-ca.crt; \
        CA_FILE="/tmp/build-ca.crt"; \
    fi; \
    export SSL_CERT_FILE="${CA_FILE}" CARGO_HTTP_CAINFO="${CA_FILE}"; \
    python3 scripts/build_protocol_wasm.py; \
    rm -f /tmp/build-ca.crt

# Stage 2: Build the ANSSI-CSP Vite + React + restty browser workspace.
FROM docker.io/oven/bun:1.4.5-slim@sha256:b780593f3e10918cbdaec3d5a08d52224b9198069a65eb47812085c2ec007643 AS web-builder

WORKDIR /src

COPY package.json bun.lock bunfig.toml tsconfig.base.json ./
COPY apps/web/ apps/web/
COPY --from=wasm-builder /src/apps/web/src/generated /src/apps/web/src/generated
COPY --from=wasm-builder /src/apps/web/public/wasm /src/apps/web/public/wasm

RUN --mount=type=secret,id=extra_ca \
    --mount=type=cache,target=/root/.bun/install/cache \
    set -eu; \
    CA_FILE="/etc/ssl/certs/ca-certificates.crt"; \
    if [ -s /run/secrets/extra_ca ]; then \
        cat /etc/ssl/certs/ca-certificates.crt /run/secrets/extra_ca > /tmp/build-ca.crt; \
        CA_FILE="/tmp/build-ca.crt"; \
    fi; \
    export SSL_CERT_FILE="${CA_FILE}" NODE_EXTRA_CA_CERTS="${CA_FILE}"; \
    bun install --frozen-lockfile; \
    bun run --cwd /src/apps/web build; \
    test -f /src/apps/web/dist/index.html; \
    test -f /src/apps/web/dist/wasm/ghostty-vt.wasm; \
    test -f /src/apps/web/dist/wasm/spookbox-protocol.wasm; \
    rm -f /tmp/build-ca.crt

# Stage 3: Build the single `spookbox` Rust binary with embedded web assets.
# Uses glibc (bookworm) because upstream `microsandbox-utils 0.8.4` targets glibc `ioctl`.
FROM docker.io/library/rust:1.100.0-slim-bookworm@sha256:bb875b0f8ce726053e259034848c471840e96bfe591fd52556178ae9a05e6126 AS rust-builder

ARG SPOOKBOX_FEATURES=cloud,server
WORKDIR /src

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential \
        ca-certificates \
        cmake \
        pkg-config \
    && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock ./
COPY .cargo/ .cargo/
COPY crates/ crates/
COPY --from=web-builder /src/apps/web/dist /src/apps/web/dist

RUN --mount=type=secret,id=extra_ca \
    --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/target \
    set -eu; \
    CA_FILE="/etc/ssl/certs/ca-certificates.crt"; \
    if [ -s /run/secrets/extra_ca ]; then \
        cat /etc/ssl/certs/ca-certificates.crt /run/secrets/extra_ca > /tmp/build-ca.crt; \
        CA_FILE="/tmp/build-ca.crt"; \
    fi; \
    export SSL_CERT_FILE="${CA_FILE}" CARGO_HTTP_CAINFO="${CA_FILE}"; \
    GCC_LIB_DIR="$(dirname "$(gcc -print-libgcc-file-name)")"; \
    export RUSTFLAGS="-L native=${GCC_LIB_DIR} -l static=gcc_eh -C link-arg=-Wl,--as-needed"; \
    cargo build --release --locked \
        -p spookbox-cli \
        --no-default-features \
        --features "${SPOOKBOX_FEATURES}"; \
    mkdir -p /out; \
    cp /src/target/release/spookbox /out/spookbox; \
    strip /out/spookbox; \
    if readelf -d /out/spookbox | grep -q 'libgcc_s'; then \
        echo "unexpected dynamic libgcc_s dependency in /out/spookbox" >&2; \
        readelf -d /out/spookbox >&2; \
        exit 1; \
    fi; \
    rm -f /tmp/build-ca.crt

# Stage 4: Minimal Google Distroless Debian 13 runtime (UID 10001, zero shell/libssl/libgcc/pkg-manager).
FROM gcr.io/distroless/base-nossl-debian13:nonroot@sha256:a6d287ece9070d33e24682f426e24c95f3ee30ca5a5ffc0826d6be87aba0441b AS runtime

LABEL org.opencontainers.image.title="spookbox" \
      org.opencontainers.image.description="Remote-first isolated microVM browser terminal workspace and CLI gateway" \
      org.opencontainers.image.source="https://github.com/spookbox/spookbox" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=rust-builder --chown=0:0 --chmod=0555 /out/spookbox /usr/local/bin/spookbox
COPY --chown=0:0 templates/ /etc/spookbox/templates/

USER 10001:10001

ENV HOME=/tmp \
    SPOOKBOX_BACKEND=cloud \
    SPOOKBOX_LISTEN=0.0.0.0:8080 \
    SPOOKBOX_TEMPLATES_DIR=/etc/spookbox/templates

EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/spookbox"]
CMD ["serve"]

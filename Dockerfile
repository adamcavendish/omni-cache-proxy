# syntax=docker/dockerfile:1

# Keep dependencies in separate stages so CI can always rerun the tests.
FROM node:lts-trixie-slim AS ui-deps
WORKDIR /src/apps/admin
COPY apps/admin/package.json apps/admin/package-lock.json ./
RUN npm install --global "npm@$(node -p 'require("./package.json").devEngines.packageManager.version')"
# Use the public registry even when the lockfile was generated with a mirror.
RUN npm ci --replace-registry-host=always --no-audit --no-fund

FROM ui-deps AS ui-builder
COPY apps/admin/ ./
RUN npm run check -- src vite.config.ts index.html package.json tsconfig.json \
    && npm test && npm run build

# CI passes the resolved stable version even if the base image lags behind.
FROM rust:1-trixie AS rust-deps
WORKDIR /src
ARG RUST_TOOLCHAIN=stable
RUN rustup toolchain install "$RUST_TOOLCHAIN" --profile minimal \
    && rustup default "$RUST_TOOLCHAIN" \
    && rustc --version
ENV CARGO_BUILD_WARNINGS=deny CARGO_INCREMENTAL=0 RUST_BACKTRACE=1
COPY Cargo.toml Cargo.lock ./
# Cargo needs a target for dependency resolution. Discard the placeholder
# and its fingerprints before adding the actual source and embedded console.
RUN mkdir src && touch src/lib.rs \
    && cargo test --release --locked --lib --no-run \
    && cargo clean --release --package omni-cache-proxy \
    && rm src/lib.rs

FROM rust-deps AS rust-builder
COPY config.example.toml ./
COPY src/ ./src/
COPY --from=ui-builder /src/apps/admin/dist ./apps/admin/dist
RUN cargo test --release --locked --lib
RUN cargo build --release --locked --bin omni-cache-proxy

# Minimal runtime image (no Node.js, no curl, no apps/admin/dist directory)
FROM debian:trixie-slim AS runtime
LABEL org.opencontainers.image.title="Omni Cache Proxy" \
      org.opencontainers.image.description="Stateless multi-replica software distribution cache and forwarding proxy" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0"

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates liblzma5 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 ocp \
    && useradd --uid 10001 --gid 10001 --create-home ocp \
    && mkdir -p /var/cache/omni-cache-proxy/spool /etc/omni-cache-proxy/keyrings /etc/omni-cache-proxy/tls \
    && chown -R ocp:ocp /var/cache/omni-cache-proxy /etc/omni-cache-proxy

COPY --from=rust-builder /src/target/release/omni-cache-proxy /usr/local/bin/omni-cache-proxy

USER 10001:10001
WORKDIR /var/cache/omni-cache-proxy
EXPOSE 8080 3142 9090
STOPSIGNAL SIGTERM

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/omni-cache-proxy", "healthcheck", "--url", "http://127.0.0.1:9090/healthz", "--timeout-secs", "4"]

ENTRYPOINT ["/usr/local/bin/omni-cache-proxy"]
CMD ["serve", "--config", "/etc/omni-cache-proxy/config.toml"]

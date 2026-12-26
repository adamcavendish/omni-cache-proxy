# syntax=docker/dockerfile:1

# Stage 1: Build the embedded React admin console with Vite+ (vp)
FROM node:22-bookworm-slim AS ui-builder
WORKDIR /src/apps/admin
RUN npm install -g vite-plus@0.3.0
COPY apps/admin/package.json apps/admin/pnpm-lock.yaml* apps/admin/package-lock.json* ./
RUN vp install --frozen-lockfile || vp install
COPY apps/admin/ ./
RUN vp check && vp test --run && vp build

# Stage 2: Compile the single-binary Rust release with rust-embed
FROM rust:1.95-bookworm AS rust-builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src/ ./src/
COPY --from=ui-builder /src/apps/admin/dist ./apps/admin/dist
RUN cargo build --release --locked --bin omni-cache-proxy

# Stage 3: Minimal runtime image (no Node.js, no curl, no apps/admin/dist directory)
FROM debian:bookworm-slim AS runtime
LABEL org.opencontainers.image.title="Omni Cache Proxy" \
      org.opencontainers.image.description="Stateless multi-replica software distribution cache and forwarding proxy" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0"

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home ocp \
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

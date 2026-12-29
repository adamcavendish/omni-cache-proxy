# Package the native Linux release binary built on the matching Ubuntu runner.
ARG UBUNTU_VERSION=26.04
FROM ubuntu:${UBUNTU_VERSION}
LABEL org.opencontainers.image.title="Omni Cache Proxy" \
      org.opencontainers.image.description="Stateless multi-replica software distribution cache and forwarding proxy" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0"

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates git liblzma5 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 ocp \
    && useradd --uid 10001 --gid 10001 --create-home ocp \
    && mkdir -p /var/cache/omni-cache-proxy/spool /etc/omni-cache-proxy/keyrings /etc/omni-cache-proxy/tls \
    && chown -R ocp:ocp /var/cache/omni-cache-proxy /etc/omni-cache-proxy

COPY --chmod=755 target/release/omni-cache-proxy /usr/local/bin/omni-cache-proxy

USER 10001:10001
WORKDIR /var/cache/omni-cache-proxy
EXPOSE 8080 3142 9090
STOPSIGNAL SIGTERM

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/omni-cache-proxy", "healthcheck", "--url", "http://127.0.0.1:9090/healthz", "--timeout-secs", "4"]

ENTRYPOINT ["/usr/local/bin/omni-cache-proxy"]
CMD ["serve", "--config", "/etc/omni-cache-proxy/config.toml"]

# Dual-Replica Docker Compose Topology

Starts a local RustFS 1.0.7 instance (`127.0.0.1:9000` S3 API / `127.0.0.1:9001` console) plus two stateless, read-only-rootfs Omni Cache Proxy replicas (`proxy-a` on `8081`/`9091`, `proxy-b` on `8082`/`9092`) configured with all 20 protocol-aware upstreams.

## Quickstart

Follow the [quickstart](../../README.md#quickstart) to start RustFS before
the two replicas and verify a shared cache hit. Both replicas use the
published multi-architecture image by default.

```bash
# From deploy/compose, add Prometheus and Grafana (http://127.0.0.1:3000)
docker compose --profile observability up -d
```

### Archive cache permissions

The published image runs as UID and GID `10001`. On Docker hosts that mount
the staging directory as `root:root` with mode `0755`, the proxy can cache
the Cargo index but cannot stage crate archives. Both replicas can report
healthy while crate downloads return `x-ocp-cache: origin-pass-through`.
The same permissions can cause HTTP 500 on npm tarball downloads.

Check both mounts from the container user's perspective.

```sh
for service in proxy-a proxy-b; do
  docker compose exec -T "$service" test -w /var/cache/omni-cache-proxy/spool \
    || echo "$service cannot write to the spool"
done
```

The example sets the owner and mode on both mounts for the non-root proxy.
If upgrading an older file, check that both replicas have this setting.
Keep the root filesystem read-only.

```yaml
tmpfs:
  - /var/cache/omni-cache-proxy/spool:rw,noexec,nosuid,size=1g,uid=10001,gid=10001,mode=0700
```

Run `docker compose up -d --wait` to recreate the affected containers.
With an empty archive cache the first request should return `origin-fill`
and the second should return `direct-hit`.

```sh
for port in 8081 8082; do
  curl -fsS -D - -o /dev/null \
    "http://127.0.0.1:$port/cargo/default/crates/serde/1.0.228/download" \
    | grep -i '^x-ocp-cache:'
done
```

To check a tarball download, run this in a temporary directory. It should
write `is-number-7.0.0.tgz`.

```sh
npm pack is-number@7.0.0 --ignore-scripts --registry http://127.0.0.1:8081/npm/default/
```

### Run a local build

On Ubuntu, build the release binary for the local Linux architecture first.
The Dockerfile copies `target/release/omni-cache-proxy` into a matching Ubuntu
image. Run these commands from the repository root with Docker, Rust, Node.js,
Vite+ and `just` installed.

```bash
just ui-install
just release-build
ubuntu=$(source /etc/os-release && echo "$VERSION_ID")
docker build --build-arg "UBUNTU_VERSION=$ubuntu" -t omni-cache-proxy:local .
OCP_IMAGE=omni-cache-proxy:local docker compose -f deploy/compose/docker-compose.yml up
```

> Production note: Pin the exact RustFS image digest (`rustfs/rustfs@sha256:...`), inject strong secrets via secret files (`*_FILE`) instead of defaults, keep RustFS off public networks, and disable bucket versioning so GC deletes reclaim physical storage rather than creating delete markers.

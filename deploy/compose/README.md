# Dual-Replica Docker Compose Topology

Starts a local RustFS 1.0.7 instance (`127.0.0.1:9000` S3 API / `127.0.0.1:9001` console) plus two stateless, read-only-rootfs Omni Cache Proxy replicas (`proxy-a` on `8081`/`9091`, `proxy-b` on `8082`/`9092`) configured with all 20 protocol-aware upstreams.

## Quickstart

Run these commands from `deploy/compose`. Both replicas use the published
multi-architecture image by default.

```bash
# Core dual-replica proxy + RustFS
docker compose up

# Include Prometheus + pre-provisioned Grafana dashboard (http://127.0.0.1:3000)
docker compose --profile observability up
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

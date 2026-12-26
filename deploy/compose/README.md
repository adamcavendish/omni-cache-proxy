# Dual-Replica Docker Compose Topology

Starts a local RustFS 1.0.7 instance (`127.0.0.1:9000` S3 API / `127.0.0.1:9001` console) plus two stateless, read-only-rootfs Omni Cache Proxy replicas (`proxy-a` on `8081`/`9091`, `proxy-b` on `8082`/`9092`) configured with all 20 protocol-aware upstreams.

## Quickstart

```bash
# Core dual-replica proxy + RustFS
docker compose up --build

# Include Prometheus + pre-provisioned Grafana dashboard (http://127.0.0.1:3000)
docker compose --profile observability up --build
```

> Production note: Pin the exact RustFS image digest (`rustfs/rustfs@sha256:...`), inject strong secrets via secret files (`*_FILE`) instead of defaults, keep RustFS off public networks, and disable bucket versioning so GC deletes reclaim physical storage rather than creating delete markers.

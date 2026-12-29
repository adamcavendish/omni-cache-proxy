# Omni Cache Proxy — Production Operations Runbook

This runbook documents production deployment invariants, secret lifecycle procedures, sharded storage operations, rolling upgrades, and alert remediation for **Omni Cache Proxy**.

## 1. Deployment Invariants

1. **Stateless Replicas:** Omni Cache Proxy keeps durable cache state in object storage. Each replica needs its own writable `storage.cache_dir` for in-flight staging and disposable Git repositories. Mount it on `tmpfs` (`emptyDir: { medium: Memory }`) with `readOnlyRootFilesystem: true`. See [Git mirrors](DEVELOPMENT.md#git-mirrors) for sizing and traffic metrics.
2. **RustFS / S3 Bucket Non-Versioning:** Disable S3 bucket versioning on the cache bucket so GC `DeleteObject` calls physically reclaim storage instead of accumulating delete markers. Keep RustFS off public networks and pin an immutable image digest (`rustfs/rustfs@sha256:...`).
3. **Explicit `public_base_url`:** Always set `public_base_url` explicitly in `config.toml`. Rewriting never trusts inbound `Host` or `X-Forwarded-*` headers.
4. **Control-Plane Isolation:** Keep the admin listener (`listeners.admin`, default `9090`) on a private `ClusterIP` service / internal network protected by `NetworkPolicy` and strong `OCP-Authorization` tokens. Never expose port `9090` on public ingress.

## 2. Secret Injection & Key Rotation

### 2.1 File-Mounted Secrets (`*_FILE`) & Strict Mode

Always enable `OCP_STRICT_SECRETS=1` in production so the binary refuses to boot with a fallback signing key. Prefer Kubernetes/Docker mounted secret files over inline environment variables:

| Environment Variable | File Variant | Purpose |
| --- | --- | --- |
| `OCP_S3_ACCESS_KEY` | `OCP_S3_ACCESS_KEY_FILE` | RustFS / S3 access key (required) |
| `OCP_S3_SECRET_KEY` | `OCP_S3_SECRET_KEY_FILE` | RustFS / S3 secret key (required) |
| `OCP_SIGNING_KEY` | `OCP_SIGNING_KEY_FILE` | Active HMAC/encryption key for PyPI & GitHub LFS sealed tokens |
| `OCP_SIGNING_PREV_KEY` | `OCP_SIGNING_PREV_KEY_FILE` | Previous signing key retained during zero-downtime rotation |
| `OCP_ADMIN_READ_TOKEN` | `OCP_ADMIN_READ_TOKEN_FILE` | Read-only admin UI / `/admin/api/*` token |
| `OCP_ADMIN_REFRESH_TOKEN` | `OCP_ADMIN_REFRESH_TOKEN_FILE` | Wildcard (`*`) refresh + shard GC admin token |
| `OCP_ADMIN_SCOPED_TOKENS` | `OCP_ADMIN_SCOPED_TOKENS_FILE` | Least-privilege CI / ops tokens (`id:secret=scope1,scope2`) |

Example `admin-scoped-tokens` file (semicolon or newline separated):
```text
# CI pipelines limited to their own routes
ci-rust:replace-with-random-token-1=crates_io:default
ci-k8s:replace-with-random-token-2=helm:jetstack,oci:ghcr
# Dedicated maintenance job allowed to run shard GC only
ops-gc:replace-with-random-token-3=gc:*
# Read-only console auditor
auditor:replace-with-random-token-4=read_only
```

### 2.2 Zero-Downtime Signing Key (`kid`) Rotation

PyPI file tokens and GitHub LFS object tokens embed their `kid`. Rotate across replicas in two rolling updates without invalidating in-flight downloads:

1. **Step 1 (Dual-Key Rollout):** Set `OCP_SIGNING_PREV_KID=k1`, `OCP_SIGNING_PREV_KEY_FILE=.../k1`, `OCP_SIGNING_KID=k2`, `OCP_SIGNING_KEY_FILE=.../k2`. Perform a rolling restart (`maxUnavailable: 0`). New tokens are minted with `k2`; tokens minted with `k1` continue verifying on all replicas.
2. **Step 2 (Retire Old Key):** After the maximum client download window (at least 1 hour), unset `OCP_SIGNING_PREV_KID` / `OCP_SIGNING_PREV_KEY_FILE` and roll again.

### 2.3 Data-Plane mTLS Mode

When `listeners.data_plane.auth_mode = "mtls"`:
- Mount `tls.crt`, `tls.key`, and `ca.crt` into `/etc/omni-cache-proxy/tls` (mode `0400`).
- During CA rotation, bundle both old and new CA certificates in `ca.crt` first, rotate client certificates, then remove the old CA and perform a rolling restart.

### 2.4 Console access and troubleshooting

- Start with **Connect** using a read token on the private admin listener. The unauthenticated preview contains examples only. No token is needed to view that sample. Keep admin tokens out of client configuration and telemetry.
- All authenticated users can inspect public package names, route policies and recent job results across the deployment. Issue tokens only to trusted readers. A route scope limits refresh writes. Use a separate `gc:*` token for collection.
- Inspect **Cache** for live entries. For partial results, compare `unreadable_shards` with the shared storage display and check S3 health before concluding that an object is absent. Search matches recorded labels. Historical hash-only entries cannot be backfilled. Label storage increases the serialized ledger size per entry, so account for this when sizing busy shards.
- Place the UI and API on the same origin. During upgrades, target one replica for a console session and for each CI job. The API, refresh records and request counters are replica-local. Do not replay a timed-out request against another replica expecting deduplication.
- See the [console API and migration notes](ADMIN_API.md#pre-release-api-changes) before replacing the pre-release build. Check upstream URLs for embedded credentials, queries or fragments, which configuration validation rejects.

## 3. Graceful Shutdown & Rolling Upgrades

1. Kubernetes executes `preStop: sleep 5` while removing the pod from Service endpoints.
2. On `SIGTERM` (or `SIGINT`), `omni-cache-proxy` immediately flips `/readyz` to `HTTP 503 Service Unavailable` (`{"proxy_ready": false, "draining": true, ...}`) while `/healthz` continues returning `200 OK`.
3. After `OCP_PRE_SHUTDOWN_WAIT_SECS` (default `0`, use `5` if not running a `preStop` hook), listeners stop accepting new TCP connections and drain in-flight requests up to `OCP_SHUTDOWN_DRAIN_SECS` (default `15`).
4. Ensure `terminationGracePeriodSeconds >= preStopSleepSecs + OCP_PRE_SHUTDOWN_WAIT_SECS + OCP_SHUTDOWN_DRAIN_SECS + 5`.

## 4. Storage Sizing, Shard GC & `storage_epoch` Migration

- **Shard Sizing Rule of Thumb:** Total cache capacity = `shard_count × max_bytes_per_shard`. Use `16`–`64` shards in multi-replica clusters to keep CAS contention near zero. Ensure `max_bytes_per_shard >= max_single_object_bytes` and `spool.sizeLimit >= max_concurrent_fill_bytes`.
- **Periodic & Manual Shard GC:**
  - Background GC runs every `OCP_GC_INTERVAL_SECS` (default `300`; `0` disables).
  - Trigger an immediate sweep via the Admin UI **Operations → Run collection** button or API:
    ```bash
    curl -fsS -X POST http://127.0.0.1:9090/admin/api/gc \
      -H "OCP-Authorization: $OCP_GC_TOKEN"
    ```
- **Changing `shard_count` or Sharding Layout (`storage_epoch` Bump):**
  - Never change `storage.shard_count` in place under the same `storage_epoch`; shard hash routing would diverge between replicas.
  - Increment `storage_epoch` by `+1` in `config.toml` together with the new `shard_count`, roll out all replicas, and optionally delete objects under the old `epoch/<old>/` S3 prefix once all pods run the new epoch.

## 5. Alert Response Playbook

| Alert | Probable Cause | Remediation |
| --- | --- | --- |
| `OcpReplicaDown` | Process crash, OOMKill, or network partition | Check `kubectl logs` / `kubectl describe pod`; verify `spool.sizeLimit` and `resources.limits.memory` accommodate `max_concurrent_fill_bytes`. |
| `OcpIntegrityFailureDetected` | Upstream mirror served corrupted/truncated file, mismatched digest, or invalid OpenPGP/Ed25519 signature | Inspect structured JSON logs (`integrity`) for route & resource; confirm upstream health or switch mirror URL. Corrupted bytes were rejected before publishing to S3. |
| `OcpShardQuotaRejections` | Shard cap reached or quarantined unknown-outcome tickets occupying quota | Trigger `POST /admin/api/gc`, verify RustFS latency and non-versioned bucket setting, or increase `max_bytes_per_shard` / bump `storage_epoch` with higher `shard_count`. |
| `OcpShardCasConflictsHigh` | Heavy concurrent write contention on too few shards | Increase `storage.shard_count` via a planned `storage_epoch` increment. |
| `OcpLowCacheHitRatio` | RustFS degraded (`/readyz` `cache_status: degraded`), short retention TTLs, or cache-busting client queries | Check `/readyz` and the readable shard count in **Operations**. Verify RustFS health and `artifact_retention_ttl_secs`. |

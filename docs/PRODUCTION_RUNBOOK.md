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

- Before upgrading from 0.1.3, restrict access to the private admin listener. Anyone who can reach it can read live cache labels, versions, route endpoints and policies, storage and metrics, even when no tokens are configured. Enforce any additional reader restrictions at the network or access gateway.
- Use **Sign in** to view refresh history, including resource names and failures, or perform maintenance. Any valid token can read this replica's recent job results. A route scope limits refresh writes. Use a separate `gc:*` token for collection. Keep admin tokens out of client configuration and telemetry.
- Inspect **Cache** for live entries. For partial results, compare `unreadable_shards` with the shared storage display and check S3 health before concluding that an object is absent. Search matches recorded labels. Historical hash-only entries cannot be backfilled. Label storage increases the serialized ledger size per entry, so account for this when sizing busy shards.
- Place the UI and API on the same origin. During upgrades, target one replica for a console session and for each CI job. The API, refresh records and request counters are replica-local. Do not replay a timed-out request against another replica expecting deduplication.
- See the [console API and migration notes](ADMIN_API.md#pre-release-api-changes) before replacing the pre-release build. Check upstream URLs for embedded credentials, queries or fragments, which configuration validation rejects.

### Outbound proxies

To send only the generic Git route at `/git/github/` through a CONNECT
proxy, add the following tables to the replica configuration. If the route
already exists, add just the `proxy` line to that table.

```toml
[proxies.corp]
url = "http://proxy.internal:3128"

[routes.git.github]
upstream_base_url = "https://github.com"
metadata_retention_ttl_secs = 2592000
proxy = "corp"
```

The separate `/github/default/git/` endpoint belongs to
`[routes.github.default]`. That route also handles web downloads, API, raw
and LFS. For GitHub LFS, include `github-cloud.githubusercontent.com` in
its `allowed_redirect_hosts` after reviewing the destination. If the batch
or download uses a proxy, an unlisted download host yields a per-object 403.

To share a proxy across protocols, keep the proxy definition and add
domain rules. Quote domain keys in TOML.

```toml
[transport]
default_proxy = "direct"

[transport.domains]
"github.com" = "corp"
"*.githubusercontent.com" = "corp"
```

All 20 route types use the same precedence. An explicit route `proxy`
(including `"direct"`) applies to all approved hops. Otherwise each hop
uses the exact domain, then the longest matching wildcard suffix, then
`default_proxy`, then direct. A wildcard covers subdomains at any depth
and excludes the suffix itself. Redirects and derived URLs such as token
services undergo their own destination checks. A proxy rule grants no
additional access. Storage, health checks and inbound APT CONNECT tunnels
remain independent. Omni ignores system proxy environment variables and
never retries a failed proxy request directly.

These rules cover requests made by Omni. Clients can also contact external
services themselves. For example, .NET 10 can fetch repository signature
metadata directly from `api.nuget.org` even when the NuGet package and
version list are served by Omni.

Omni resolves each origin and sends its approved IP and port in CONNECT.
Verify DNS in the replica and allow IP targets on the proxy, including
port 80 for HTTP origins. A proxy requiring hostnames in CONNECT is
incompatible. Origin Host, TLS SNI and certificate verification still use
the original name. A private proxy endpoint does not require
`allow_private_upstream`. Warm Git checkouts still contact the origin to
check visibility and negotiate refs. Check the [proxy counters](ADMIN_API.md#health-and-metrics)
when diagnosing failures.

Use an `https://` proxy URL for Basic authentication to protect credentials
on the first hop. Set `basic_auth_env = "OCP_PROXY_CORP"` under
`[proxies.corp]`. Mount a dedicated file containing `user:password` and set
`OCP_PROXY_CORP_FILE` to its path. The file takes precedence over
`OCP_PROXY_CORP`. Use uppercase letters, digits and underscores after
`OCP_PROXY_` and omit the `_FILE` suffix in TOML. Never embed credentials
in the URL. The server reads credentials at startup and fails if they are
missing or malformed. Restart replicas after rotating the secret.

With Helm, keep the existing routes in `config.routesToml` and add the
tables there. For a key named `proxy-corp` in `secrets.existingSecret`,
set `secrets.proxyAuthFiles` to `{ OCP_PROXY_CORP: proxy-corp }`. See also
the [Compose override](../deploy/compose/README.md#outbound-proxy).

Upgrade all replicas with their current configuration before adding the
new fields. Remove those fields before rolling back to an older binary.
An egress-only change leaves cache keys, `config_revision` and
`storage_epoch` unchanged.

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

### Changing the shard layout

Keep the shard count, per-shard limits and epoch consistent across replicas
sharing a bucket. The [ledger key](../src/cache/engine.rs) for shard zero
is `shards/s0000/ledger.json` across epochs. The [stored ledger](../src/cache/ledger.rs)
contains the epoch and limits. Changing only `storage_epoch` makes existing
ledgers unreadable. Changing the shard count can send the same key to a
different shard.

For a new layout, plan a cold cache and allow for the extra origin traffic.

1. Prepare a separate empty, non-versioned bucket. Configure the new replicas
   with that bucket, a new `storage_epoch` and the intended layout.
2. Check `cache_status` is `ok` on each replica's `/readyz` response. Verify
   a cold fill and a cross-replica hit before shifting client traffic.
3. Drain the old replicas. Keep the old bucket and matching configuration
   together for rollback. Each bucket has its own capacity budget.

## 5. Alert Response Playbook

| Alert | Probable Cause | Remediation |
| --- | --- | --- |
| `OcpReplicaDown` | Process crash, OOMKill, or network partition | Check `kubectl logs` / `kubectl describe pod`; verify `spool.sizeLimit` and `resources.limits.memory` accommodate `max_concurrent_fill_bytes`. |
| `OcpIntegrityFailureDetected` | Upstream mirror served corrupted/truncated file, mismatched digest, or invalid OpenPGP/Ed25519 signature | Inspect structured JSON logs (`integrity`) for route & resource; confirm upstream health or switch mirror URL. Corrupted bytes were rejected before publishing to S3. |
| `OcpShardQuotaRejections` | Shard cap reached or quarantined tickets occupying quota | Check RustFS latency, bucket versioning and charge categories. Run GC for eligible objects. Quarantined bytes remain charged. For more capacity, plan a [new layout](#changing-the-shard-layout). |
| `OcpShardCasConflictsHigh` | Concurrent writes to the same shards | Check which keys contend. If writes span many keys, consider [a new layout with more shards](#changing-the-shard-layout). |
| `OcpLowCacheHitRatio` | RustFS degraded (`/readyz` `cache_status: degraded`), short retention TTLs, or cache-busting client queries | Check `/readyz` and the readable shard count in **Operations**. Verify RustFS health and `artifact_retention_ttl_secs`. |

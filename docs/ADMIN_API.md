# Console and admin API

The release binary serves the console, API, health checks and metrics on
the admin listener. Use port `9090` for [config.example.toml](../config.example.toml)
or `9091` and `9092` for the [local Compose replicas](../README.md#quickstart).
Keep this listener private and use TLS for remote access.

## Access

Anyone who can reach the private admin listener can read the current
overview, cache inventory and index versions. This includes package names,
client URLs, route policies, storage usage and replica counters. Anonymous
requests omit credentials. The overview returns an empty `jobs` array,
`can_gc: false` and `can_refresh: false` on every route.

Select **Sign in** to view refresh history or perform maintenance. The
console stores a validated admin token in this tab's session storage.
**Sign out** clears the token and reloads the live read-only view.
The theme selector follows the system by default. Language and theme
preferences persist independently of the session.

Use the configured header (`OCP-Authorization` by default) or
`Authorization: Bearer <token>`. Invalid credentials return 401 even
on read endpoints. Refresh history and writes require a valid admin
token. Missing credentials return 401 on those paths. Insufficient
write scope returns 403. Any valid token can inspect all job results.
Scopes limit writes. Give CI access to the required route, for example
`crates_io:default`. Collection requires `gc:*` or `*` and applies to every
shard. See the [runbook](PRODUCTION_RUNBOOK.md) for secret mounts and scopes.

## Endpoints

The following paths are relative to `/admin/api`.

| Request | Result |
| --- | --- |
| `GET /overview` | Client endpoints and policies in `routes[]`, permissions (`can_refresh` and `can_gc`), storage, counters, per-ecosystem `surfaces` and up to 50 recent jobs for signed-in readers. |
| `GET /cache` | Up to 50 live objects per page. Filter by `ecosystem`, `route` or `q` (ASCII case-insensitive substring, up to 256 bytes). Pass `next` as the next `cursor`. Reset it when filtering. |
| `GET /cache/{shard}/{generation}/versions` | Up to 500 distinct versions from a supported public index up to 2 MiB. Missing or expired generations return 404. Storage or integrity failures return 503. |
| `POST /refresh` | Refresh 1–256 resources on one route. GitHub performs live validation and has no manual refresh. |
| `GET /refresh/{id}` | Authenticated status and per-resource results on the replica that accepted the job. Use the returned `refresh_id`. |
| `POST /gc` | Retire expired entries and collect eligible objects. Check `failed_shards` even on HTTP 200. |

## Partial failures

HTTP 200 can include incomplete results. Check `unreadable_shards` before
using inventory totals and inspect each refresh result before starting a
build. For refresh retries, keep the same request and idempotency key on
the accepting replica. Resolve a conflicting key (409) before retrying.
Wait for capacity when the queue is full (429).

For GC, `failed_shards` counts shards with at least one failure. Each
`shards[].error` is `null` on success or a diagnostic string on failure.
A shard can reclaim some objects and report a failure in the same sweep.
Failed deletions stay charged until a later sweep confirms removal. Use
the counts for automation. Diagnostic text can change and excludes raw
storage response bodies.

## Inspect a shared entry

With a source build, inspect the [quickstart](../README.md#quickstart) from
replica B without a token. If you use the published 0.1.3 image, set
`OCP_ADMIN_READ_TOKEN` to the Compose read token and add
`-H "OCP-Authorization: $OCP_ADMIN_READ_TOKEN"` to the command.

```sh
curl -fsS \
  'http://127.0.0.1:9092/admin/api/cache?ecosystem=crates_io&route=default&q=serde'
```

Each page scans each shard once. Concurrent changes can affect pagination.
Check `unreadable_shards` before concluding an object is absent. Active
reservations, expired entries and objects pending deletion can count toward
capacity without appearing in the live inventory.

Labels exclude query strings, headers and opaque GitHub paths. Older entries
with only a key hash remain unlabeled until republished. Cargo sparse, npm,
PyPI JSON, NuGet flat-container and Dart Pub indexes support version inspection.
The console can generate a pinned command from a listed version. Check for
a separate archive entry to confirm it has been downloaded. The admin API
does not expose raw object downloads.

## Refresh before a CI build

Use a token with `crates_io:default` scope and a unique key per build.
Set `OCP_CI_TOKEN` and `CI_BUILD_ID` in the job environment. This example
refreshes two sparse index entries on replica A. Package archives are
downloaded when clients request them.

```sh
curl -fsS 'http://127.0.0.1:9091/admin/api/refresh?wait=true&timeout_secs=30' \
  -H "OCP-Authorization: $OCP_CI_TOKEN" \
  -H "Idempotency-Key: cargo-$CI_BUILD_ID" \
  -H 'Content-Type: application/json' \
  -d '{"ecosystem":"crates_io","route_id":"default","resources":["serde","tokio"]}'
```

Check `status` and each entry in `results`. A job can be `running`,
`completed`, `partial_failed` or `failed`. The default wait is 30 seconds,
capped at 120. A timeout returns the current state and the worker keeps
running. Without `wait=true` a new job returns HTTP 202.

Pin retries and status requests to the same replica. An optional
`Idempotency-Key` (1–256 bytes) with the same token and request returns the
existing job. Changing the payload returns 409. Each replica admits 16 active
jobs (429 when full) and retains up to 128 jobs including active ones.
Completed records and keys expire together. Neither survives a restart.

## Health and metrics

The following paths are on the admin listener outside `/admin/api`.

- `/healthz` checks process liveness. The built-in probe is
  `omni-cache-proxy healthcheck --url http://127.0.0.1:9090/healthz`.
- `/readyz` returns 503 while draining. During a storage outage the proxy
  can still forward traffic, so check `cache_status` for `degraded` even on 200.
- `/metrics` exports Prometheus counters, including `ocp_ecosystem_requests_total`
  by ecosystem and surface. The [observability configuration](../deploy/observability/)
  includes a Grafana dashboard and alerts.

The overview's `metrics` object includes four replica-local counters for
outbound proxies. Prometheus uses the same names with an `ocp_` prefix and
`_total` suffix. No URLs or credentials appear as labels.

| Field | Counts |
| --- | --- |
| `outbound_proxy_requests` | Upstream requests sent through a selected proxy, including each redirect hop and failed attempts. Connection reuse can reduce CONNECTs. |
| `outbound_proxy_body_bytes` | Response body bytes read via proxies, including partial reads. Excludes headers and tunnel overhead. |
| `outbound_proxy_errors` | Transport failures on these requests, including CONNECT, TLS and body read failures. Origin HTTP status codes alone do not count. |
| `outbound_proxy_timeouts` | Timeouts included in the error count. |

## Pre-release API changes

When upgrading from the older per-ecosystem console, reload the browser
after replacing the binary. The 20 page endpoints were replaced by the
overview and inventory APIs. The overview response shape changed. Client
URLs on the data listener are unchanged.

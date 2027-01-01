# Changelog

## 0.1.4

### Upgrading from 0.1.3

- Restrict the admin listener to trusted readers **before upgrading**.
  Anyone who can reach it can now read package names, versions, route
  URLs and policies, storage usage and replica counters, even when no
  admin tokens are configured.
- Keep sending a valid admin token for reads during a rolling upgrade.
  Replicas running 0.1.3 still require it. Refresh history requires
  a valid token on both versions. Refresh and garbage collection keep
  their existing write scopes.
- Keep the existing bucket, `storage_epoch`, client URLs and data plane
  authentication settings.

### Changes

- The console opens on the live cache and returns to it after sign-out.
  It distinguishes empty results from unreadable shards and failed
  requests. Operations shows maintenance actions only when permitted.
- Client setup lists configured routes with copyable addresses. Opening
  a package version or Git repository from the cache carries the selection
  into the generated commands.
- The console follows the system theme by default and remembers a light
  or dark override.

## 0.1.3

### Upgrading from 0.1.2

- Upgrade all replicas with the current configuration before adding
  `proxies`, `transport` or a route's `proxy` setting. Remove these
  settings before rolling back. Keep the existing bucket and
  `storage_epoch`. Changing only the outbound proxy leaves cache keys
  and `config_revision` unchanged.
- Before enabling a proxy, verify that each replica can resolve the
  upstream names and that the proxy accepts IP addresses in CONNECT
  requests. Omni uses the original hostname for TLS verification.
  For Basic authentication, use an HTTPS proxy and mount a separate
  credential file for each proxy.

### Changes

- All 20 route types can send upstream requests through HTTP or HTTPS
  CONNECT proxies. A route setting takes precedence over domain rules
  and the default. Existing configurations connect directly. If a
  selected proxy fails, Omni never retries the request directly.
- If a Git client disconnects during `info/refs`, later requests for
  the same repository on that replica can reach the origin again.
  Clients already waiting on the cancelled request may receive one 502.
- Omni distinguishes missing objects from failed reads and keeps
  incomplete downloads out of the cache. If a storage write loses its
  reply, Omni retains the quota charge while the outcome is uncertain.
- Garbage collection reports partial failures in `failed_shards` even
  when the HTTP response is 200. Failed deletions stay charged until
  a later sweep confirms removal.

## 0.1.2

### Upgrading from 0.1.1

- Keep the existing bucket, `storage_epoch` and client URLs. Upgraded
  replicas use new cache keys for PyPI project indexes and can reuse
  cached distributions and metadata sidecars. Older replicas may still
  return HTTP 502 for HTML-only indexes during a rolling upgrade.
- For native installations, put Git on the service's `PATH` so the proxy
  can run `git upload-pack` locally. The container image includes Git.
  Without Git, the proxy forwards fetches to the origin.
- Give each replica its own writable `storage.cache_dir` for Git mirrors
  and download staging. If you reuse an older Compose file, check that
  UID 10001 can write to the spool mount on both replicas.

### Changes

- The Git and GitHub routes now share verified objects across replicas for
  anonymous Git protocol v2 fetches from public SHA-1 repositories. This
  includes shallow clones, `blob:none` checkouts and submodules. The proxy
  still checks public access and forwards ref listings to the origin.
  Authenticated requests bypass the mirror.
- pip can use HTML-only PyPI Simple indexes even when it prefers JSON.
  A client that accepts only JSON receives HTTP 406 on an HTML-only route.
- Cold PyPI downloads start streaming while the origin is still sending
  data. Matching public requests on one replica can share a transfer,
  including retries within two seconds of the last disconnect. For files
  with a trusted SHA-256 digest, the proxy holds the last byte until
  verification succeeds. Other replicas can reuse the file after the
  cache write completes.

## 0.1.1

### Upgrading from 0.1.0

- Upgrade every replica before setting Cargo's `allowed_redirect_hosts` or
  GitHub's `allow_archive_prefix`. Both are optional. Remove these fields
  before rolling back to 0.1.0, which rejects unknown settings.
- If you use the APT forward proxy, give each route a distinct repository
  root. The proxy rejects duplicate roots and chooses the most specific
  match for nested repositories.
- Expect fresh requests for npm package metadata, OCI manifests by tag,
  Git refs, Dart Pub metadata and advisories, and Helm provenance files.
  These entries use new cache keys. Keep the existing bucket and storage
  epoch. Older entries expire under the existing retention policy.
- For npm dashboards, use `ocp_requests_total` for client outcomes and
  `ocp_npm_origin_operations_total` for upstream operations. A single
  tarball request can trigger both a metadata lookup and a download.
- The Linux installer checks the glibc version required by each native
  build. Use the container image if your host has an older glibc.

### Changes

- Cargo mirrors can redirect crate downloads to approved CDN hosts.
  GitHub archive mirrors can accept a full HTTPS URL after a route prefix.
- Locked npm installs now receive registry 429 and 503 responses with
  valid `Retry-After` values. The proxy forwards attestation reads without
  caching them. The console shows npm errors separately from cache misses.
- APT and PyPI downloads work with mirrors that require a User-Agent.
  APT requests with query parameters bypass the cache. Cargo and PyPI
  indexes can redirect within the same origin.
- Redirects preserve the requested npm, OCI, Git and Dart Pub formats.
  The proxy resolves relative PyPI links from the final index URL and
  preserves the correct paths for Helm signatures, NuGet resources and
  GitHub pagination.

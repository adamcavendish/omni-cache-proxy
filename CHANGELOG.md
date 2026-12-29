# Changelog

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

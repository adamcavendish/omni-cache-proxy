# Defensive patterns

Use the section for the behavior under review. For a change spanning several
layers, follow one request all the way to its response and the next replica's
read. Check which decisions survive a retry or a client disconnect.

## Ownership and failure review

- Trace a value from construction to its last use. Start with a field
  stored by value, a borrow for a scoped operation or a move into the
  final consumer. Check whether a spawned task can stay within the
  caller's lifetime. Reject any `Arc` that survives only because a
  neighboring API already takes one. Apply the same test to existing
  fields, constructor results and clones.
- Check what a future or stream captures. Move only what it consumes.
  Verify which values are released on completion, cancellation and a
  dropped reader. A passing concurrency test cannot establish that
  shared ownership is necessary.
- Use [`OmniCacheProxyError`](error-architecture.md) for failures across
  the whole path. Look for errors lost through `.ok()`, message matching
  and outcomes that hide an error in a string. Check the actual recovery
  decision with a failure test.

## Adding an upstream

1. **Define the resources.** For each index, archive or operation, record the
   allowed methods, public and private behavior, key dimensions, integrity
   source, direct reuse window, revalidation, retention and eviction behavior.
   Include redirects, negotiation, ranges and refresh where applicable. Use
   the [route reference](../docs/CLIENTS.md#route-reference) for the client contract.
2. **Trace one client URL.** Verify [configuration](../src/config/routes.rs),
   [path classification](../src/ingress/mod.rs) and [dispatch](../src/server.rs)
   agree on the route and its public spelling.
   Test an unknown route, malformed path and disallowed method before any
   upstream call.
3. **Bind the adapter.** Check [route lookup](../src/upstreams/mod.rs) and
   [adapter registration](../src/server/adapters.rs). Keep the adapter,
   configuration and timeout tied to the correct replica and route.
   Verify client traffic and manual refresh use the same route policy.
4. **Expose the result.** Add surface counters to [metrics](../src/metrics.rs)
   and the public projection to the [catalog](../src/admin/catalog.rs).
   Advertise refresh only when a safe refresh operation exists.
   Check [labels](../src/cache/label.rs), [version inspection](../src/cache/engine/inventory.rs),
   [client names](../apps/admin/src/model.ts) and [setup recipes](../apps/admin/src/setup/recipes.ts).
   Check wire names explicitly. Dart uses `pub_dart` in Rust and `pub` on the wire.
5. **Prove the contract.** Update [example configuration](../config.example.toml)
   and client instructions. Register the fixture in [the integration target](../tests/integration/main.rs).
   Verify generated commands with the [native client and both replicas](verification.md#data-plane).

## Cache identity and freshness

- **Two valid responses can have different bytes.** Build the [cache key](../src/cache/mod.rs)
  from the route, surface, sharing scope, stable resource and actual representation.
  Test two routes and both representations in either request order. PyPI can
  return HTML when the client accepts both JSON and HTML. Keep requests
  carrying private upstream credentials outside shared reads, fills and
  in-flight joins.
- **A retained entry may need revalidation.** Apply the resource policy before
  using [HTTP freshness helpers](../src/upstreams/http_cache.rs). Account for
  client directives, upstream age and local limits. A zero reuse window
  requires revalidation. A `304` updates the matching generation's validators
  without extending its hard TTL. Exercise expiry and concurrent replacement.
- **Storage and reuse have separate conditions.** Keep `private` and
  `no-store` responses out of shared storage. For HTTP freshness, apply
  `s-maxage` before `max-age` and subtract the upstream `Age`. Test the
  cutoff itself. A failed validation cannot override a policy that requires
  successful revalidation.
- **Partial reads stay partial.** Preserve methods through redirects. Verify
  the selected generation and range bounds. A cold `HEAD` or `206` must
  never publish a complete artifact. Retain native client verification.
- **Rewritten URLs outlive a request.** Build links from the configured
  `public_base_url`. Verify [PyPI references](../src/upstreams/pypi_token.rs)
  and [LFS actions](../src/upstreams/github_token.rs) against the route and
  expiry on the receiving replica. Test a link issued by A on B during key
  rotation, then check rejection after expiry and on a different route.

## Redirects and credentials

Approve every initial URL, redirect, sidecar, token endpoint and download
action under the route's own [target policy](../src/transport/mod.rs). A
trusted internal proxy grants access only to that proxy endpoint. Pass the
approved address to [RouteClient::send](../src/transport/outbound.rs), which
pins the peer and preserves the origin's hostname for HTTP and TLS.

- A public-only route rejects a [DNS answer](../src/transport/ssrf.rs)
  containing **any** disallowed address. Test a mixed answer in both orders.
  Check for zero requests to a rejected target, even with a warm connection
  or a reachable proxy. A failed lookup supplies no approved peer.
- Rebuild headers for each hop. The [read helpers](../src/upstreams/common.rs)
  retain only the negotiation fields appropriate to the redirect mode.
  Test a host change with fixture credentials and a conditional request.
  Check `Authorization`, `Cookie`, `Proxy-Authorization` and hop-by-hop
  fields at each recipient. Proxy credentials belong only on the proxy
  handshake. Verify the allowed method and body before replaying a request.
- Check [proxy selection](../src/config/proxy.rs) for each approved hop.
  Keep explicit route overrides across redirects. A failed proxy must never
  cause a direct retry. Keep [S3](../src/cache/s3_sigv4.rs) and the
  [inbound APT tunnel](../src/ingress/tunnel.rs) independent of these rules.
  Relay APT CONNECT as opaque bytes without caching or TLS interception.

## Parsing headers and indexes

- Check the field grammar before splitting on commas or semicolons. For
  [GitHub pagination](../src/upstreams/github.rs), rewrite only `Link` targets
  under the configured base. Preserve quoted delimiters, escaped quotes,
  unrelated URLs and parameters. Test an apparent URL inside a quoted title
  next to a real link. See [RFC 8288 §3](https://www.rfc-editor.org/rfc/rfc8288.html#section-3).
- Bound decoded bytes and entry counts independently. Read through EOF or
  finish the decoder before accepting the index. Test a valid prefix with
  a truncated trailer and a small compressed input that exceeds the decoded
  limit. For [APT](../src/upstreams/apt_verify.rs), verify the signed release,
  validity period and index digest before trusting package hashes.

## Streaming and Git

- [PyPI downloads](../src/upstreams/pypi/download.rs) can share a progressing
  GET on one replica. Bound live queues and [staging](../src/cache/spool.rs).
  A late reader needs the missing prefix exactly once. Hold back the final
  byte of a digest-checked stream until verification succeeds. A client can
  stop reading at Content-Length before it observes an EOF error. Test
  truncation, slow readers, disconnection and failed publication separately.
- Match active downloads by cache key **and** exact target, including the
  query. Keep that target in memory only. A private response or a leader
  lost before headers must release waiters to fetch independently. Another
  replica can reuse only the verified, published generation.
- Keep the temporary file charged until the last reader releases it, even
  after a successful PUT. For blocking workers, test a timeout followed by
  late completion. Check the budget before and after actual disposal.
- [Git mirrors](../src/upstreams/git_mirror/mod.rs) share verified public
  objects. Check current visibility before reuse and negotiate each request
  independently. Keep gitoxide responsible for repository and pack handling.
  The [local Git process](../src/upstreams/git_mirror/repo.rs) runs
  `git upload-pack --stateless-rpc` with transports disabled. Test both
  generic Git and GitHub routes, including a warm mirror that loses visibility.

## Publication and garbage collection

[SharedCache](../src/cache/engine.rs) uses conditional reads to validate local
snapshots. Reconfirm the generation and expiry before opening bytes. Keep
[ledger transitions](../src/cache/ledger.rs) safe to reapply after a CAS
conflict. Perform external I/O outside the retried mutation.

- Reserve space including the envelope, write the immutable object, then
  publish with the matching active ticket and storage epoch. Account for
  reserved, published, retiring and quarantined bytes against the same limit.
- Retire the pointer before deleting an object. Release the retiring charge
  only after confirmed deletion. Follow the [write failure cases](error-architecture.md#write-outcomes)
  for lost replies. Check the [model](../specs/tla/README.md) if these
  transitions change.

## Admin access and observability

Limit anonymous reads on the private admin listener to overview, inventory
and versions. Keep job history and writes inside the [authenticated router](../src/admin/mod.rs).
Reject invalid credentials even on read endpoints. Enforce write scopes in [operations](../src/admin/operations.rs)
even if a caller bypasses the UI. Test denied actions for zero side effects.
Keep refresh IDs, idempotency and counters local to the accepting replica.

Project public fields explicitly. Exclude queries, signed URLs, opaque tokens
and credential paths. Use bounded metric labels. Count bytes from frames
actually consumed, including partial reads. Check [metric definitions](../docs/ADMIN_API.md#health-and-metrics)
before attributing a counter to network traffic.

## Configuration and upgrades

Check defaults and unknown fields in the [config parser](../src/config/mod.rs).
Test the old configuration with the new binary. Validate the example and
affected [Compose files](../deploy/compose/) or [rendered Helm configuration](../deploy/helm/omni-cache-proxy/templates/configmap.yaml).
Older binaries reject new fields. Document when to enable them and how
to remove them before rollback. A change to outbound routing alone leaves
cache identity and storage layout intact.

## Loopback fixtures and timing

- Bind an ephemeral loopback port and signal readiness before issuing a
  request. Encapsulate concurrent request logs in a recorder. Assert the
  method, headers and bytes observed by each peer, including denied hops.
- For a replay test, drain the first request before returning a redirect.
  Otherwise an early write failure can pass a test intended to check the
  redirect decision. See the [transport probes](../tests/integration/aioduct_probe.rs)
  for local HTTP, TLS and CONNECT peers.
- Use channels or barriers to pause a response at the relevant boundary.
  When measuring small writes, check `TCP_NODELAY` on both proxy legs and
  the origin. Drop the client, stop peers and await shutdown without
  blocking the executor that drives the connections.

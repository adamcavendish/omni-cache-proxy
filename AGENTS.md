# Omni Cache Proxy

Omni serves software clients through a Rust proxy. Replicas share an S3
cache and keep their own counters and refresh jobs. A separate admin listener
serves the API and the embedded React console.

## Before planning, editing or reviewing

Start with the contract and coding standards. Use the source map below
to locate work. If an implementation conflicts with a rule, flag the gap,
fix it within the scope of the change and report any remaining debt.
Never weaken a standard to match existing code.

- For Rust, follow the [Rust coding standards](contributing/rust-coding-standards.md).
  Start with [one owner and borrows](contributing/rust-coding-standards.md#ownership-and-borrowing).
  Challenge every `Arc` in the design, including ones already present.
  Omni ships as a binary. Check compatibility for the CLI, configuration,
  client protocols, admin HTTP API and shared storage. The internal Rust
  library has [no API stability guarantee](contributing/rust-coding-standards.md#rust-visibility-enums-and-matching).
  Check the [safety proof](contributing/rust-coding-standards.md#unsafe-code) when applicable.
  For React, TypeScript or CSS, follow the [console standards](contributing/console-coding-standards.md).
- For changes to routing, cache decisions, streaming, publication or permissions,
  check the matching [defensive patterns](.agents/defensive-patterns.md).
- Use `OmniCacheProxyError` as the only project error. For errors,
  retries, cancellation or fallback, trace the decision through
  [error handling](.agents/error-architecture.md) to the client and shared state.
- Read the relevant contract below. Update it with observable behavior changes.
  For protocol changes, verify the applicable RFC or ecosystem specification.
  Cite the section in the implementation and the test that checks it.

## Find the owner

| Change | Contract and starting point |
| --- | --- |
| New ecosystem or resource type | [Route reference](docs/CLIENTS.md#route-reference) and [adapter checklist](.agents/defensive-patterns.md#adding-an-upstream) |
| URL, method or listener | [Client examples](docs/CLIENTS.md#client-examples), [path classification](src/ingress/mod.rs), [dispatch](src/server.rs) |
| Adapter ownership, timeouts or refresh dispatch | [Replica registry](src/server/adapters.rs), [borrowed handlers](src/upstreams/mod.rs), [admin catalog](src/admin/catalog.rs) |
| Redirects, DNS, TLS or outbound proxies | [Outbound policy](docs/PRODUCTION_RUNBOOK.md#outbound-proxies), [target approval](src/transport/mod.rs), [single-hop transport](src/transport/outbound.rs) |
| Cache identity, revalidation or integrity | [Client contracts](docs/CLIENTS.md), [protocol adapters](src/upstreams/), [cache key](src/cache/mod.rs) |
| S3, quota, TTL, shard layout or GC | [Ledger model](specs/tla/README.md), [transitions](src/cache/ledger.rs), [storage operations](src/cache/engine.rs), [layout changes](docs/PRODUCTION_RUNBOOK.md#changing-the-shard-layout) |
| Admin API, refresh, inventory or metrics | [API contract](docs/ADMIN_API.md), [admin router](src/admin/mod.rs), [counters](src/metrics.rs) |
| Console or client setup | [Product](PRODUCT.md), [design](DESIGN.md), [console](apps/admin/src/), [client examples](docs/CLIENTS.md#client-examples) |
| Configuration, secrets or deployment | [Schema](src/config/mod.rs), [example](config.example.toml), [runbook](docs/PRODUCTION_RUNBOOK.md), [Compose](deploy/compose/README.md), [Helm](deploy/helm/omni-cache-proxy/) |
| Packaging or release | [Release procedure](docs/DEVELOPMENT.md#publish-a-release), [workflow](.github/workflows/ci.yml). Pushing a numeric release tag triggers publication. |

## Boundaries

- The adapter decides what a specific resource can share, how to verify it and
  when to revalidate. Keep storage and transport independent of client policy.
- Use the locked `aioduct` dependency for HTTP to upstreams. Report a missing
  capability with the version, reproducer and expected behavior. Keep local
  dependency checkouts out of the build.
- Keep upstream credentials, proxy credentials and admin tokens separate.
  Never put secrets in cache keys, logs, screenshots or test evidence.

## Verification

Use the [verification guide](.agents/verification.md) to choose tests and
evidence for every affected area. Start with a focused test. Run `just ci`
for the local Rust and console suite after [setup](docs/DEVELOPMENT.md#develop-locally).
Data plane changes require native clients against public upstreams on two
replicas. Console and control plane changes require a browser check of the
embedded release build. Report commands, results and any missing coverage.

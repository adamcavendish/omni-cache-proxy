# Verifying a change

Run commands from the repository root. Combine the sections that apply.
Before each commit, run tests that exercise the changed behavior. Record
the commands, pass, fail and ignored counts, plus any cases left unverified.
Keep evidence outside the source tree and redact credentials.

## Focused checks

Choose the relevant commands below. Integration modules share [one Cargo
target](../tests/integration/main.rs). Use the module name as a test filter
and check that matching tests actually ran.

```sh
# Outbound routing, TLS, redirects and forwarding
cargo test --locked --lib transport::outbound
just probe-aioduct

# Streaming and both Git entry points
cargo test --locked --test integration -- pypi_e2e::download git_e2e github_e2e

# Ledger, fault injection, sharding and mTLS
cargo test --locked --test integration -- cache_ledger_spec fault_and_release_spec multishard_and_mtls

# Admin scopes, refresh concurrency and graceful shutdown
cargo test --locked --test integration -- admin_api_spec ci_concurrency_e2e production_ops_spec

# Configuration parsing and validation
cargo run --locked -- validate-config --config config.example.toml
```

For the local suite run `just ui-install` on first setup, then `just ci`.
The [recipes](../Justfile) cover formatting, Clippy, Rust tests, console
checks, tests and the UI build. For documentation changes, resolve the
changed links and anchors, check command names against `just --list` and
exercise the examples you changed. Use relative links for repository files.
Separate static checks from test results.

## Rust documentation and examples

[CI](../.github/workflows/ci.yml) builds the Rust docs with warnings denied
and runs library and integration tests with nextest. Nextest skips doctests.
The crate does not yet deny `missing_docs`, `clippy::unwrap_used`,
`clippy::expect_used` or `clippy::panic` globally. Review public items and
panic paths explicitly. Also check [ownership](../contributing/rust-coding-standards.md#ownership-and-borrowing)
and the [single error type](error-architecture.md#review-checklist).

Run both commands when changing public Rust documentation.

```sh
RUSTDOCFLAGS=-Dwarnings cargo doc --locked --no-deps
cargo test --locked --doc
```

The second command finds examples in crate documentation. For a standalone
Markdown guide, run `rustdoc --test` on the file with the required edition
and dependencies, or test the examples in a consumer crate. Check the
number of discovered examples against the file. See the
[Rust verification table](../contributing/rust-coding-standards.md#enforcement-and-verification)
for the rules that still require review.

## Shared storage

For S3 or ledger changes, configure an **isolated test instance** using
[both sets of RustFS variables](../docs/DEVELOPMENT.md#testing). If set,
`OCP_TEST_RUSTFS_ENDPOINT` and `RUSTFS_PEER_ENDPOINT` must also point to the
test instance. Run `just test-rustfs` to include the live tests skipped by
the default suite.

Check quota conservation during lost replies and deletion, generation
visibility from a second replica, and independent capacity and TTL eviction.
For changes to modeled transitions, compare the Rust behavior with the
[weak and hardened TLC configurations](../specs/tla/README.md#running-with-tlc2).

## Data plane

For adapter, cache reuse or forwarding changes, run controlled fixtures and
fault injection, then exercise the affected public upstreams with native
clients. A fixture run with real RustFS still uses fixture origins.

1. Run two replicas of the changed build with the same isolated bucket,
   layout and signing keys, and separate staging directories. The
   [quickstart](../README.md#quickstart) uses a published image by default.
   Use [local images](../deploy/compose/README.md#run-a-local-build) or
   the binaries under test.
2. Use a fresh client cache per run. Pin the same resource and representation
   on A and B. Follow [client setup](../docs/CLIENTS.md#client-examples)
   with the relevant tools, such as Cargo, pip, apt, Git and Git LFS. Check
   rewritten URLs and redirects for traffic bypassing Omni.
3. For cacheable resources, measure a cold fill on A and reuse on B. Exercise
   revalidation, expiry and refresh as supported. For pass-through traffic,
   verify no shared read or publication. After a private request, repeat
   anonymously on B and confirm it cannot obtain private content.
4. Record each replica's counter deltas, actual origin requests and body
   bytes, and hit or pass-through outcomes. Use a recording peer or proxy
   to cover operations missing from counters. A full-fetch counter misses
   validation requests. For Git, report [visibility, ref queries and PACK
   bytes](../docs/DEVELOPMENT.md#git-mirrors) separately.

## Console and control plane

For console, API, embedded assets, refresh or other operator-facing changes,
run `just ui-check ui-test ui-build` and the affected integration tests.
Then run `just release-build` and [start the resulting binary](../docs/DEVELOPMENT.md#run-a-single-replica)
with a test configuration. The debug build serves the API without the bundle.

Open the release admin listener in a real browser. Check the affected flow
as an anonymous reader and in a signed-in session. Compare displayed values with the [API](../docs/ADMIN_API.md),
exercise the relevant permission and error states, and inspect both locales
and layouts in light and dark themes when changing UI. Capture and review screenshots of the rendered
result. Report their paths alongside the API observations.

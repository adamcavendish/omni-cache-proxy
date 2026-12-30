# Rust coding standards

These rules govern design, implementation and review across the library,
CLI and tests. When existing code conflicts with a rule, treat it as a
defect. Apply the same standard to code you write and code you reuse.

Target Rust 2024 on the [latest stable toolchain](../docs/DEVELOPMENT.md#develop-locally).
Reserve nightly for isolated tooling such as Miri.

## Imports

- **Import names explicitly.** This includes the binary, integration tests
  and shared fixtures. Reserve glob imports such as `use super::*;` for
  `#[cfg(test)]` unit-test modules.
- **Group imports by origin.** Put `std` first, dependencies next and
  `crate::`, `super::` or `self::` last. Sort within groups and separate
  groups with a blank line.
- **Name each re-export.** Use `pub use error::OmniCacheProxyError;`.
  Never use `pub use module::*;`. Adding a module item must not expand the
  public API implicitly.
- **Put imports at the top of the module.** A qualified path at the use site
  is appropriate when a separate import would need its own `#[cfg]` guard.

## Ownership and borrowing

- **Start with one owner.** Store fields by value. Borrow for work scoped
  to that owner, including across `.await`. Move a value when ownership
  transfers. Before introducing or retaining `Arc` or `Rc`, identify the
  independent owners, why they need the same allocation and when each
  releases it. Reject shared ownership when a borrow, move or narrower
  task lifetime suffices. Neither `async` nor a `'static` bound implies
  shared ownership.
- **Justify each clone.** Never clone to appease the borrow checker.
  Move a value into its last consumer. Account for allocation, atomic
  reference counts and retention on request paths. Inspect repeated
  clones of strings, route tables, headers and handles inside loops.
- **Move frames through the pipeline.** Use borrowed slices for parsing and
  `Bytes` for shared immutable chunks. Avoid copying a payload into a fresh
  vector at every boundary. Check how much memory a retained slice pins.
- **Encapsulate synchronization.** Keep locks and guards private to the
  owning type. Register a waiter or extract the needed data in a short
  critical section. Always release the guard before `.await`.

A lookup borrows its result from the table. The caller can drop the search
key immediately and use the result without cloning it.

```rust
use std::collections::BTreeMap;

fn route<'a, T>(routes: &'a BTreeMap<String, T>, id: &str) -> Option<&'a T> {
    routes.get(id)
}

let routes = BTreeMap::from([("public".to_owned(), 60_u64)]);
let selected = {
    let id = String::from("public");
    route(&routes, &id)
};
assert_eq!(selected, Some(&60));
```

See Google's [ownership and borrowing guidance](https://google.github.io/styleguide/rustguide.html#ownership-and-borrowing).

## Function inputs and outputs

- **Borrow the least restrictive view.** Read through `&T`, `&[T]`, `&str`,
  `&Path` and `Option<&T>`. Keep `&Arc<T>`, `&Box<T>`, `&Vec<T>`, `&String`
  and `&Option<T>` out of read APIs. Require a concrete container only for
  an operation that depends on the container itself.
- **Accept traversal without allocation.** For reusable helpers that only
  walk inputs, accept an iterator or `impl IntoIterator<Item = T>`. Use a
  slice for indexing, repeated passes or simpler internal code.
- **Return lazy results where useful.** Use a concrete iterator or
  `impl Iterator` when callers can filter or stop early. Return `Vec<T>`
  when the implementation already owns one or callers need ownership or
  random access.
- **Use `impl Into<T>` deliberately.** Public setters taking ownership can
  accept `impl Into<String>` or `impl Into<Bytes>` when callers have several
  natural input types. Keep internal parameters concrete to limit type
  inference work and monomorphization.
- **Use plain integers for public limits.** Use `usize` for in-memory
  indexing and explicit widths such as `u32` for shard counts and `u64`
  for byte budgets. Keep validated `NonZero*` types internal. Check arithmetic
  and conversions before allocating, indexing or charging quota.
- **Validate the final settings.** Check individual ranges and relationships
  in `build()` or before I/O if there is no build step.
  Distinguish a zero limit (`OmniCacheProxyError::ZeroLimit { field }`)
  from an invalid range or combination (`OmniCacheProxyError::InvalidConfig`).
  Preserve meaningful zeros. Zero shards is invalid, while a zero
  revalidation window disables direct reuse.
- **Name ambiguous choices.** Replace positional flags with an enum when
  the caller chooses between actions. For example, `Release` and `Retire`
  communicate what happens to a reservation. Keep `bool` for an unambiguous
  yes-or-no question.
- **Mark builders and lazy futures `#[must_use]`.** On builders and custom
  future types, explain the consequence, for example
  `#[must_use = "the request is sent only when the future is polled"]`.
  Ordinary `async fn` futures already carry a warning. Await them, return
  them or give the task to an explicit owner.
- **Prefer `async fn` or return-position `impl Trait` in traits (RPITIT).**
  State `+ Send` on returned futures where the caller needs that guarantee.
  Box futures only where dynamic dispatch requires type erasure. Define
  the boxed future type once and preserve its borrow lifetime.

See Google's [function input and output guidance](https://google.github.io/styleguide/rustguide.html#function-inputs-and-outputs).

## Rust visibility, enums, and matching

Omni ships as a binary. The Rust library is an implementation detail of
the binary and its tests. Its API has no compatibility guarantee across
releases. Change signatures and update all in-tree callers together.
Skip compatibility wrappers and migration guides for Rust-only changes.

- **Document every public item.** Include getters, struct fields and enum
  variants. Start rustdoc with a one-sentence summary.
  Specify units, bounds, side effects, timeout scope, cancellation and reuse
  where applicable. For request APIs, describe whether callers can retry or
  replay the body. Describe recoverable failures under `# Errors` and cite
  the governing protocol section for wire behavior.
- **Mark extensible public enums `#[non_exhaustive]`.** Keep a closed set
  exhaustive when every new variant should force a decision at each match.
- **Spell out known variants.** Match closed enums exhaustively. When
  consuming a non-exhaustive enum from another crate, name known cases,
  including intentionally ignored ones. Reserve the required wildcard for
  future cases and give it safe behavior. Use `if let` or `let ... else`
  for a single case.
- **Check the configuration operators deploy.** When changing `Config`,
  test how the binary reads existing TOML files and applies defaults.
  Update Rust struct literals directly. Document any required changes to
  deployed configuration in the [runbook](../docs/PRODUCTION_RUNBOOK.md).
- **Start private.** Widen to `pub(super)`, `pub(crate)` or `pub` only for
  an identified consumer. Keep unit-test hooks under `#[cfg(test)]` and
  integration fixtures in the test target. Isolate fuzz and benchmark
  hooks behind dedicated gates. Never expose constructors solely for
  a harness.
- **Keep `lib.rs` thin.** Put declarations, crate attributes,
  compile-time guards, named re-exports and small type aliases there.
  Keep parsers, implementations and harnesses in their owning modules.
  Keep CLI parsing and process setup in the binary.
- **Write documentation, comments and test names in English.** Explain the
  invariant behind a non-obvious decision. Update the [client guide](../docs/CLIENTS.md),
  [admin API](../docs/ADMIN_API.md) or [runbook](../docs/PRODUCTION_RUNBOOK.md)
  in the same change as the behavior. Document new Cargo features, their
  defaults and supported combinations in the [development guide](../docs/DEVELOPMENT.md).
  Keep console translations in both locales.

See Google's guidance on [public enums](https://google.github.io/styleguide/rustguide.html#apply-non_exhaustive-to-publicly-exposed-enums)
and [matching non-exhaustive enums](https://google.github.io/styleguide/rustguide.html#dont-omit-patterns-on-non_exhaustive-enums-when-matching).

## Error handling

**Define exactly one project error type, `OmniCacheProxyError`.** Use it
in public APIs, internal helpers, adapters, background tasks and the CLI.
Define it once in the library and re-export it at the crate root.

- **Choose the return type by the caller's decision.** Return `T` for
  infallible work, `Option<T>` for ordinary absence and
  `Result<T, OmniCacheProxyError>` for fallible work. An origin response
  remains a response even for 4xx or 5xx. A failed read must never look
  like clean EOF or a cache miss.
- **Spell `Result<T, OmniCacheProxyError>` directly.** Never define or
  re-export a result alias. Do not return strings, erased errors or a
  dependency's error type from Omni functions.
- **Keep the error a structured value.** Make the enum `#[non_exhaustive]`
  and derive `Debug`, `Clone`, `PartialEq` and `Eq`. Give failures requiring
  different decisions distinct variants or typed fields. Reject opaque
  `Other` cases, message-only payloads and `Arc` wrappers. Borrow
  `&OmniCacheProxyError` to classify a failure.
- **Preserve typed context.** Use `OmniCacheProxyError::Context` with a
  `Box<OmniCacheProxyError>` cause and safe operation or route metadata.
  Classifiers must see through context. Keep secrets, signed URLs, parser
  input and response bodies out of all fields, including debug output.
- **Convert dependencies at entry.** Extract the operation, error kind,
  OS code, timeout phase or write certainty while those facts are available.
  Never store the foreign error, parse its display text or require a
  downstream downcast. A signature fixed by an external trait stays inside
  its adapter. Convert at the first Omni boundary.
- **Extend the single enum.** Add a variant for a new failure. Never
  define a second public or private `*Error`, even for a large subsystem.
  Shared data such as an operation or limit kind can be a plain enum.
  Such data neither implements `std::error::Error` nor serves as the
  error half of a `Result`.
- **Separate control flow from failure.** Use `*Outcome`, `*Disposition`
  or `*Rejection` for normal scheduling or retry decisions. These types
  must not implement `std::error::Error`. When a decision needs to retain
  a failure, carry `OmniCacheProxyError`. Never hide a failure in
  `Unavailable(String)` or discard it with `.ok()`.
- **Derive `thiserror::Error` on the root.** Use explicit conversions when
  the same input has different meanings at different call sites. For a
  recursive context, ensure `Error::source()` exposes the inner
  `OmniCacheProxyError` itself. Implement the trait manually only if the
  derive cannot preserve that contract.
- **Keep library paths free of panics.** Handle malformed inputs, I/O,
  closed channels and cancellation without `unwrap`, `expect` or `panic!`.
  For a programmer invariant the type system cannot express, prove it at
  the call site and document any public panic condition under `# Panics`.
  Tests may assert fixture invariants.

This standalone example shows a fragment of the target enum. In the
application, extend the single definition and import it everywhere else.
A caller can distinguish quota pressure from a lost write reply without
inspecting a message.

```rust
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
enum OmniCacheProxyError {
    #[error("requested {requested} bytes with {available} available")]
    QuotaExceeded { requested: u64, available: u64 },
    #[error("object write outcome unknown")]
    WriteOutcomeUnknown,
}

fn check_quota(requested: u64, available: u64) -> Result<(), OmniCacheProxyError> {
    if requested > available {
        return Err(OmniCacheProxyError::QuotaExceeded { requested, available });
    }
    Ok(())
}

let full = OmniCacheProxyError::QuotaExceeded { requested: 12, available: 7 };
assert_eq!(check_quota(12, 7), Err(full.clone()));
assert_eq!(full, full.clone());
assert_ne!(full, OmniCacheProxyError::WriteOutcomeUnknown);
assert_eq!(check_quota(7, 7), Ok(()));
```

Use the [error review guide](../.agents/error-architecture.md) to check
conversions, recovery decisions and client-visible failures.

## Runtime, `Send` and conditional compilation

- **Keep runtime dependencies at the edges.** Run asynchronous I/O on
  Tokio. Keep parsers, policy decisions and state transitions independent
  of the executor. Route all upstream HTTP through `aioduct` and enforce
  the same target policy on redirects, retries and manual refreshes.
- **Constrain futures at the scheduling boundary.** `tokio::spawn` requires
  a `Send + 'static` future and output. Borrow for concurrent work within
  one handler, for example with `tokio::join!`. Add `Send`, `Sync` or
  `'static` bounds only where the executor or interface needs them.
- **Isolate platform and build differences.** Confine platform-specific
  signal handling and asset embedding to their respective modules.
  Keep cache, authorization and routing rules consistent across builds.
- **Gate symmetrically and fail explicitly.** Apply matching `#[cfg]`
  conditions to modules, imports, re-exports, implementations, variants,
  match arms and tests. Keep features additive. Reject invalid combinations
  with `compile_error!` and invalid runtime settings during validation.
  Return `OmniCacheProxyError::Unsupported` if a requested policy cannot
  run. Never silently drop a verification or access policy.
- **Check the affected targets.** Keep the native Linux AMD64 and ARM64
  release paths working. Exercise both sides of a changed conditional.
  Review [CI build selection](../.github/workflows/ci.yml) before claiming
  both architectures or release-only paths have run.
- **Keep blocking work off executor threads.** Use async I/O and timers.
  Move blocking filesystem calls, synchronous process waits and CPU-heavy
  parsing into bounded workers. A timed-out `spawn_blocking` task can keep
  running. Provide cooperative cancellation and retain the resource
  budget until the worker actually releases the resources.

### Time, resource limits and cancellation

Use an injected wall clock for persisted timestamps and TTL decisions.
Use monotonic deadlines for local waits. Keep a waiter's
own deadline when sharing work. Include units in configuration and wire fields.

Bound queues, frame accumulation and decoded output. Verify declared lengths
and enforce limits as bytes arrive, even for streams of unknown length.
Define who signals completion, wakes waiters, releases temporary files
and settles a reservation after each failure or cancellation.
A reader disconnect and the end of a shared fill are separate events.

## Unsafe code

- **Exhaust safe options first.** Prefer safe pinning or a projection helper
  such as `pin_project_lite` to unchecked projection. Isolate unavoidable I/O
  and buffer operations in the smallest possible adapter with a safe interface.
- **Explain every unsafe operation.** Put a `// SAFETY:` comment immediately
  before each block proving the bounds, initialization, lifetime and aliasing
  assumptions that apply. Document unsafe functions under `# Safety`.
  For a read adapter, prove that only initialized bytes advance the
  cursor, exactly once on success.
  Pending and error paths must leave the caller's cursor unchanged.
- **Test the proof.** Exercise empty buffers, partial reads, pending polls,
  errors and cancellation in both directions. Run focused Miri tests for
  supported code with a nightly toolchain. For unsupported system calls,
  isolate the memory operation and exercise the I/O path in native tests.
  Record the coverage gap.

## Testing, contract coverage and protocol references

- **Place tests with the behavior.** Keep unit tests in `#[cfg(test)] mod tests`
  beside the owner. Group integration scenarios by contract and share
  fixtures within the integration target. Name each test for the guarantee
  it protects. Avoid linking a new binary for every scenario.
- **Run the same contract against the relevant implementations.** Share
  origin fixtures, recorders and assertions. Run shared storage scenarios
  against both an in-memory store and a real RustFS instance. Keep
  backend-specific probes separate. Test each route through its public entry
  point, including refresh when supported. Check client results, origin
  requests and bytes, and the state visible to the second replica.
- **Isolate timeouts and environment changes.** Use a controlled clock for TTL
  boundaries and barriers or channels for task ordering. Scope a necessary
  timeout override to the slow case and explain it. Reserve `#[ignore = "..."]`
  for an explicit external dependency. Reproduce and fix flaky tests.
  Rust 2024 makes `std::env::set_var` and `remove_var` unsafe. Pass config
  directly or set `Command::env` on a child process.
- **Run examples explicitly.** Prefer executable rustdoc tests. Use `no_run`
  for examples requiring network services and `compile_fail` for rejected
  types. Run `cargo test --locked --doc` separately from nextest. Standalone
  Markdown examples need their own compilation check.
- **Trace protocol decisions to their specification.** Cite the RFC section
  or ecosystem specification at the implementing branch and the shared test
  assertion. Verify the role and preconditions before applying a requirement.
  For example, `If-Range` requires strong entity-tag comparison under
  [RFC 9110 §13.1.5](https://www.rfc-editor.org/rfc/rfc9110.html#section-13.1.5).
  Test both a matching strong tag and a weak tag. Distinguish stricter local
  cache policy from the protocol requirement.

## Enforcement and verification

Automate checks where the tool can decide the rule. Use the [Justfile](../Justfile)
and [CI workflow](../.github/workflows/ci.yml) for current commands. Apply the
[verification guide](../.agents/verification.md) for live storage, native
clients and the embedded console.

| Area | Check | Coverage |
| --- | --- | --- |
| Formatting | `just fmt-check` | rustfmt defaults, including 100-column target |
| Lints | `just clippy` or `cargo clippy --locked --all-targets -- -D warnings` | Enabled lints on the active target |
| Rustdoc and intra-doc links | `RUSTDOCFLAGS=-Dwarnings cargo doc --locked --no-deps` | Rust documentation build |
| Rustdoc examples | `cargo test --locked --doc` | Separate from nextest and standalone Markdown |
| Library and integration contracts | `cargo test --locked --lib` and `cargo test --locked --test integration` | Check selected and ignored counts |
| Storage contracts | `just test-rustfs` | Includes ignored tests on an isolated instance |
| Complete local suite | `just ci` | Rust, console and UI build with default test selection |
| Profile and target differences | `just release-build` and the applicable Linux CI jobs | Inspect the actual profiles and architectures exercised |
| Unsafe operations | Focused native tests and `cargo +nightly miri test --lib <filter>` where supported | Review the safety proof and any untested path |
| API, ownership and recovery | Code review | Verify one error type, structured conversions, minimal ownership, panic invariants and cancellation |
| Protocol coverage | Code review with the shared scenario and cited clause | Check the relevant client, backend and route combinations |

Require public documentation and panic-free library paths even where
`missing_docs`, `clippy::unwrap_used`, `clippy::expect_used` and
`clippy::panic` lack automated enforcement. See the
[verification guide](../.agents/verification.md#rust-documentation-and-examples)
for current coverage. Update this document when a design decision changes
a rule.

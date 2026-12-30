# Error handling and recovery

Use the [Rust error handling rules](../contributing/rust-coding-standards.md#error-handling)
for every failure path. **`OmniCacheProxyError` is the only error type
Omni may define.** This guide describes the target design. When a module
disagrees, record the gap and correct the affected boundary. Never extend
a legacy error enum or wrap it in the root.

## Where to classify a failure

Start at the first place that can distinguish the relevant facts. Trace
them through recovery to the client, the next request and the next replica.

| Situation | Required representation |
| --- | --- |
| A lookup can succeed without a value | `Option<T>` for absence alone, `Result<Option<T>, OmniCacheProxyError>` when the lookup can fail |
| A caller can recover differently from two failures | Distinct variants or structured fields on `OmniCacheProxyError` |
| Several variants need the same detail | A plain value such as an operation, limit kind or timeout phase. It has no error implementation or independent failure API. |
| A scheduler decides to wait, retry or skip | An ordinary decision value. Preserve `OmniCacheProxyError` if the decision carries a failure. |
| A foreign trait requires a specific result type | Keep that signature inside the implementation. Convert immediately when control returns to Omni. Define no local adapter error. |
| An HTTP or CLI caller needs a response | Map the structured error to a safe status, body or exit code at the outer boundary. Keep display text out of recovery decisions. |

For example, a cache read that can miss or fail should return
`Result<Option<Entry>, OmniCacheProxyError>`. `Ok(None)` permits a cold
fetch when policy allows. `Err(error)` requires an explicit recovery
decision. Converting the latter to a miss could overwrite unreadable state.

## Converting foreign errors

Keep the facts needed to make a decision. Extract them before discarding
the dependency's error. Use a shared conversion only when the input alone
determines the result. A socket timeout while reading an index and the same
timeout after submitting a conditional PUT have different consequences.

| Boundary | Preserve in `OmniCacheProxyError` | Decision to test |
| --- | --- | --- |
| Configuration | Field, safe route ID, parse location, invalid range or zero limit | Reject before serving. Do not expose source text or a secret path. |
| Ingress and resolution | Invalid path, unknown route, disallowed host or peer, DNS failure | Denial prevents dispatch. A failed lookup grants no permission to dial. |
| Filesystem or socket | Operation, `io::ErrorKind` and optional OS code | Distinguish absence from denial and interrupted I/O. Keep the foreign error out of the payload. |
| HTTP client | Direct or proxied hop, request or body phase, timeout or other failure | Preserve origin HTTP statuses as responses. A failed proxy must never permit a direct retry. |
| Verification | Signature rejection, expiry, digest mismatch, decoder failure or exceeded bound | Reject untrusted bytes. Distinguish truncated input from exceeding a decoded limit. |
| Staging | Single-object limit, concurrent budget or disk failure | Waiting can free concurrent capacity. It cannot change the single-object limit. |
| Conditional GET | Distinguish a malformed success from a storage failure | Treat 304 and 404 as normal outcomes. A required ETag missing from a 200 is a failure. |
| Conditional PUT | Operation, precondition conflict or unknown write outcome | Distinguish a 409 or 412 from a lost reply. Follow the [write rules](#write-outcomes). |
| Ledger | Epoch mismatch, corrupt data, stale ticket, quota or generation conflict | A capacity rejection may permit reclamation. Incompatible metadata must never trigger initialization. |

Never place raw dependency errors in `#[from]` or `#[source]` fields.
Use `OmniCacheProxyError::Context` for extra metadata around the same
error type. Check classification with and without that context.

## Read and forwarding outcomes

- A retired generation can be a miss. An invalid digest or unreadable
  ledger must propagate a failure. Never initialize an empty ledger over
  unreadable state.
- A quota rejection may lead to an intentional skip while the verified
  response still reaches the client. Keep the typed rejection until the
  caller decides. Integrity failures always prevent publication.
- A Git mirror bypass can allow ordinary upstream negotiation. If the
  proxied visibility check fails, return 502 without a second request or
  access to cached objects.
- After headers have been sent, signal a failed body to the reader. Verify
  that truncated or invalid data cannot be published or appear complete.

## Write outcomes

Trace the [fill and GC paths](../src/cache/engine.rs) against the
[ticket transitions](../src/cache/ledger.rs). The same storage error can
require different actions depending on which object was being written.

| Observation | Safe action |
| --- | --- |
| Reservation abandoned before any physical PUT | Cancel the ticket. Transfer responsibility to the commit path before starting the PUT. |
| Ledger CAS precondition fails | Invalidate the snapshot, reread and reapply the mutation within the retry bound. |
| Immutable object create collides or the PUT reply is lost | Quarantine the ticket. Keep the charge while the outcome is unresolved. |
| Object written but publication ticket superseded | Retire the unpublishable object for cleanup. Leave the winning generation intact. |
| Publication CAS reply lost | Account for a possible successful publication. Quarantine the ticket if still present. Never delete the object based on the timeout alone. |
| Retired object deletion fails | Keep the retiring charge and retry cleanup on a future sweep. |

Exercise a committed PUT with a lost reply using
[`inject_lost_reply_once`](../src/cache/backend.rs). Assert visible generations,
physical bytes and charged bytes across both replicas. See the
[ledger tests](../tests/integration/cache_ledger_spec.rs).

## Reporting failures

- Preserve enough context to act on a failure. Use a safe route ID,
  operation and status. Keep raw URLs, signed queries, origin error bodies
  and credential-bearing library messages out of client errors and logs.
- Keep the [admin contract](../docs/ADMIN_API.md) explicit. A conflicting
  idempotency key returns 409 and a full job queue returns 429. A wait
  timeout can return a running job. Poll its ID on the accepting replica.
- Check partial results even on HTTP 200. A degraded cache can still forward.
  Inspect `cache_status`, `unreadable_shards`, `failed_shards` or individual
  refresh results according to the operation.

## Review checklist

- [ ] Is `OmniCacheProxyError` the only project error, including in private
      helpers, task results and CLI code? Reject a new subsystem error,
      `Result` alias, string failure or erased error even behind a wrapper.
- [ ] Can callers select recovery by matching typed values alone? Check
      every changed conversion, conditional build and future variant.
- [ ] Do tests verify clone equality, inequality of distinct failures,
      classification through context and the concrete cause in `source()`?
- [ ] Are normal misses, skips and upstream statuses separate from errors?
      Verify that a retry respects deadlines, write certainty and body replay.
- [ ] After cancellation or a lost reply, do both replicas see the right
      generation and quota charge? Can every waiter finish?
- [ ] Check status, body completion, counters, logs, `Debug`, `Display` and
      the entire cause chain with fixture credentials. Document the public
      failure contract and update its tests.

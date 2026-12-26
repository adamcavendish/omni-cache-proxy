# Sharded CAS Cache Ledger — TLA+ / TLC Formal Model

This directory contains the independent formal state-machine specification (`ShardCacheLedger.tla`) for Omni Cache Proxy's sharded CAS cache ledger protocol and five runnable TLC2 model configurations.

## Files

- `ShardCacheLedger.tla` — Formal specification modeling two concurrent writers, a GC cleaner, generation-pinned readers, discrete wall-clock advancement/jumps, lost S3 `PutObject` replies (unknown outcomes), active ticket expiry/quarantine, late CAS commits, conditional `304` revalidation without TTL extension, and `storage_epoch` fencing.
- `ShardCacheLedger_Hardened.cfg` — Hardened protocol (all four safety guards enabled), checking 9 safety invariants, 2 liveness properties under explicit GC fairness, and deadlock freedom across the exhaustive finite state graph.
- `ShardCacheLedger_WeakUnknownOutcome.cfg` — Counterexample check (`QuarantineUnknownOutcome = FALSE`): demonstrates `NoUnchargedPhysicalObject` violation when an unknown-outcome PUT releases its reservation ticket prematurely.
- `ShardCacheLedger_WeakLateCommit.cfg` — Counterexample check (`RequireTicketForPublish = FALSE`): demonstrates `NoStaleTicketCommit` violation when a writer publishes without holding an `ACTIVE` matching ticket.
- `ShardCacheLedger_WeakDeleteOrder.cfg` — Counterexample check (`RetireBeforeDelete = FALSE`): demonstrates `PublishedObjectsExistInS3` violation when GC deletes physical bytes before retiring the published pointer.
- `ShardCacheLedger_WeakEpochFence.cfg` — Counterexample check (`CheckEpochOnWrite = FALSE`): demonstrates `EpochSafety` violation when an unfenced replica with a mismatched `storage_epoch` writes to the ledger.

## Running with TLC2

```bash
TLA2TOOLS_JAR=/path/to/tla2tools.jar

# 1. Verify weak-rule models produce expected counterexamples:
java -cp "$TLA2TOOLS_JAR" tlc2.TLC -cleanup -config ShardCacheLedger_WeakUnknownOutcome.cfg ShardCacheLedger.tla
java -cp "$TLA2TOOLS_JAR" tlc2.TLC -cleanup -config ShardCacheLedger_WeakLateCommit.cfg ShardCacheLedger.tla
java -cp "$TLA2TOOLS_JAR" tlc2.TLC -cleanup -config ShardCacheLedger_WeakDeleteOrder.cfg ShardCacheLedger.tla
java -cp "$TLA2TOOLS_JAR" tlc2.TLC -cleanup -config ShardCacheLedger_WeakEpochFence.cfg ShardCacheLedger.tla

# 2. Verify hardened model exhaustively (0 errors):
java -XX:+UseParallelGC -cp "$TLA2TOOLS_JAR" tlc2.TLC -cleanup -workers auto \
  -config ShardCacheLedger_Hardened.cfg ShardCacheLedger.tla
```

## Model Scope & Explicit Assumptions

- **Finite bounds:** Checked exhaustively for `Keys = {"k1", "k2"}`, `Writers = {"w1", "w2"}`, `Readers = {"r1"}`, `MaxSlots = 2`, `MaxGen = 3`, `MaxTime = 2`, `TTL = 1`.
- **Liveness assumptions:** `EventuallyReclaimsRetiring` and `EventuallyReclaimsSettledUnknown` hold under weak fairness (`WF_vars`) on `GcDeleteRetiring` and `GcReconcileUnknown` — modeling eventual storage recovery and fair background GC scheduling.
- **What this proves vs. does not prove:** Exhaustive TLC checking proves that the ledger state-transition rules uphold quota conservation, generation monotonicity, unknown-outcome quarantine, and epoch safety within the modeled concurrency bounds. It does **not** prove RustFS S3 semantics, network behavior, or production scale; those remain separately verified by `tests/integration/rustfs_probe.rs`, `tests/integration/cache_ledger_spec.rs`, and `tests/integration/fault_and_release_spec.rs`.

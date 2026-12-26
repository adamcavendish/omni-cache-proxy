--------------------------- MODULE ShardCacheLedger ---------------------------
(*
  Formal specification of Omni Cache Proxy's sharded CAS cache ledger.

  Models:
    - Fixed-capacity shard budget (`MaxSlots`) with mutually exclusive accounting
      buckets: published, active/unknown publication tickets, and retiring objects.
    - Two concurrent proxy writers, a GC cleaner, readers holding generation-pinned
      handles, discrete clock jumps/expiry, lost S3 PUT replies (unknown outcomes),
      late commits after ticket cancellation, and mixed storage-epoch writers.
    - Configurable policy flags so TLC can first reproduce known counterexamples
      under weak rules and then exhaustively verify the hardened protocol.
*)

EXTENDS Naturals, FiniteSets

CONSTANTS
    Keys,
    Writers,
    Readers,
    MaxSlots,
    MaxGen,
    MaxTime,
    TTL,
    LocalEpoch,
    QuarantineUnknownOutcome,
    RequireTicketForPublish,
    CheckEpochOnWrite,
    RetireBeforeDelete

VARIABLES
    now,
    ledgerEpoch,
    nextGen,
    published,
    tickets,
    retiring,
    s3Objects,
    writerState,
    readerHandles,
    everPublished,
    retiredGens,
    staleCommitViolated,
    epochViolated

vars == <<
    now,
    ledgerEpoch,
    nextGen,
    published,
    tickets,
    retiring,
    s3Objects,
    writerState,
    readerHandles,
    everPublished,
    retiredGens,
    staleCommitViolated,
    epochViolated
>>

Gens == 1..MaxGen

NoEntry == [present |-> FALSE, gen |-> 0, expiresAt |-> 0, rev |-> 0]
NoHandle == [open |-> FALSE, key |-> "NONE", gen |-> 0]

PublishedGens ==
    { published[k].gen : k \in { kk \in Keys : published[kk].present } }

\* Authoritative charged slots: every published entry, active ticket, unknown-outcome
\* ticket, and retiring physical object occupies 1 mutually exclusive capacity slot.
ChargedSlots ==
    Cardinality(PublishedGens)
    + Cardinality(DOMAIN tickets)
    + Cardinality(retiring)

WriterInFlightForGen(g) ==
    \E w \in Writers :
        writerState[w].phase \in {"PUTTING", "PUT_OK"}
        /\ writerState[w].gen = g

HasActiveTicketForKey(k) ==
    \E g \in DOMAIN tickets :
        tickets[g].key = k /\ tickets[g].state = "ACTIVE"

-----------------------------------------------------------------------------

Init ==
    /\ now = 0
    /\ ledgerEpoch = LocalEpoch
    /\ nextGen = 1
    /\ published = [k \in Keys |-> NoEntry]
    /\ tickets = [g \in {} |-> [key |-> "NONE", writer |-> "NONE", state |-> "ACTIVE"]]
    /\ retiring = {}
    /\ s3Objects = {}
    /\ writerState = [w \in Writers |-> [phase |-> "IDLE", gen |-> 0, key |-> "NONE"]]
    /\ readerHandles = [r \in Readers |-> NoHandle]
    /\ everPublished = {}
    /\ retiredGens = {}
    /\ staleCommitViolated = FALSE
    /\ epochViolated = FALSE

-----------------------------------------------------------------------------
(* Actions *)

\* 1. Writer reserves a publication ticket for key `k` before uploading to S3.
Reserve(w, k) ==
    /\ writerState[w].phase = "IDLE"
    /\ ledgerEpoch = LocalEpoch
    /\ nextGen <= MaxGen
    /\ ~HasActiveTicketForKey(k)
    /\ ChargedSlots + 1 <= MaxSlots
    /\ LET g == nextGen IN
        /\ nextGen' = nextGen + 1
        /\ tickets' = [x \in (DOMAIN tickets \cup {g}) |->
                         IF x = g
                         THEN [key |-> k, writer |-> w, state |-> "ACTIVE"]
                         ELSE tickets[x]]
        /\ writerState' = [writerState EXCEPT ![w] = [phase |-> "PUTTING", gen |-> g, key |-> k]]
    /\ UNCHANGED <<now, ledgerEpoch, published, retiring, s3Objects,
                   readerHandles, everPublished, retiredGens,
                   staleCommitViolated, epochViolated>>

\* 2. S3 single PutObject lands immutably and returns HTTP 200 OK to writer `w`.
PutSuccess(w) ==
    /\ writerState[w].phase = "PUTTING"
    /\ LET g == writerState[w].gen IN
        /\ s3Objects' = s3Objects \cup {g}
        /\ writerState' = [writerState EXCEPT ![w].phase = "PUT_OK"]
    /\ UNCHANGED <<now, ledgerEpoch, nextGen, published, tickets, retiring,
                   readerHandles, everPublished, retiredGens,
                   staleCommitViolated, epochViolated>>

\* 3. Fault injection: S3 PutObject actually lands in S3, but the network reply is lost/timed out.
PutLostReply(w) ==
    /\ writerState[w].phase = "PUTTING"
    /\ LET g == writerState[w].gen IN
        /\ s3Objects' = s3Objects \cup {g}
        /\ writerState' = [writerState EXCEPT ![w].phase = "PUT_UNKNOWN"]
    /\ UNCHANGED <<now, ledgerEpoch, nextGen, published, tickets, retiring,
                   readerHandles, everPublished, retiredGens,
                   staleCommitViolated, epochViolated>>

\* 4. Clean failure before landing bytes in S3 (e.g. spool limit / checksum mismatch / abort).
PutFailedClean(w) ==
    /\ writerState[w].phase = "PUTTING"
    /\ LET g == writerState[w].gen IN
        /\ g \notin s3Objects
        /\ tickets' = [x \in (DOMAIN tickets \ {g}) |-> tickets[x]]
        /\ writerState' = [writerState EXCEPT ![w] = [phase |-> "IDLE", gen |-> 0, key |-> "NONE"]]
    /\ UNCHANGED <<now, ledgerEpoch, nextGen, published, retiring, s3Objects,
                   readerHandles, everPublished, retiredGens,
                   staleCommitViolated, epochViolated>>

\* 5. Writer handles lost-reply / unknown-outcome PUT:
\*    - Hardened (`QuarantineUnknownOutcome = TRUE`): keeps quota charged in UNKNOWN state.
\*    - Weak (`QuarantineUnknownOutcome = FALSE`): naively releases ticket, leaving uncharged S3 object!
HandleUnknownOutcome(w) ==
    /\ writerState[w].phase = "PUT_UNKNOWN"
    /\ LET g == writerState[w].gen IN
        /\ IF QuarantineUnknownOutcome THEN
             IF g \in DOMAIN tickets
             THEN tickets' = [tickets EXCEPT ![g].state = "UNKNOWN"]
             ELSE tickets' = tickets
           ELSE
             \* Weak rule: drops ticket immediately without proving physical absence.
             tickets' = [x \in (DOMAIN tickets \ {g}) |-> tickets[x]]
        /\ writerState' = [writerState EXCEPT ![w] = [phase |-> "IDLE", gen |-> 0, key |-> "NONE"]]
    /\ UNCHANGED <<now, ledgerEpoch, nextGen, published, retiring, s3Objects,
                   readerHandles, everPublished, retiredGens,
                   staleCommitViolated, epochViolated>>

\* 6. Ticket expires or is superseded/quarantined while a writer is slow (modeling lease timeout).
\*    Hardened protocol quarantines the ticket (never drops quota while writer may still land bytes!).
ExpireActiveTicketToUnknown(g) ==
    /\ g \in DOMAIN tickets
    /\ tickets[g].state = "ACTIVE"
    /\ tickets' = [tickets EXCEPT ![g].state = "UNKNOWN"]
    /\ UNCHANGED <<now, ledgerEpoch, nextGen, published, retiring, s3Objects,
                   writerState, readerHandles, everPublished, retiredGens,
                   staleCommitViolated, epochViolated>>

\* 7. Writer attempts CAS Publish after PutSuccess.
Publish(w) ==
    /\ writerState[w].phase = "PUT_OK"
    /\ ledgerEpoch = LocalEpoch
    /\ LET g == writerState[w].gen
           k == writerState[w].key
           validTicket ==
               g \in DOMAIN tickets
               /\ tickets[g].state = "ACTIVE"
               /\ tickets[g].writer = w
               /\ tickets[g].key = k
       IN
        IF RequireTicketForPublish THEN
            IF validTicket THEN
                /\ tickets' = [x \in (DOMAIN tickets \ {g}) |-> tickets[x]]
                /\ IF published[k].present THEN
                     /\ retiring' = retiring \cup {published[k].gen}
                     /\ retiredGens' = retiredGens \cup {published[k].gen}
                   ELSE
                     /\ retiring' = retiring
                     /\ retiredGens' = retiredGens
                /\ published' = [published EXCEPT ![k] =
                                   [present |-> TRUE, gen |-> g, expiresAt |-> now + TTL, rev |-> 1]]
                /\ everPublished' = everPublished \cup {<<k, g>>}
                /\ writerState' = [writerState EXCEPT ![w] = [phase |-> "IDLE", gen |-> 0, key |-> "NONE"]]
                /\ UNCHANGED <<now, ledgerEpoch, nextGen, s3Objects, readerHandles,
                               staleCommitViolated, epochViolated>>
            ELSE
                \* Hardened rejection: ticket was quarantined/superseded -> move physical object
                \* to retiring (reclaiming UNKNOWN ticket slot) and abort publish cleanly!
                /\ tickets' = [x \in (DOMAIN tickets \ {g}) |-> tickets[x]]
                /\ retiring' = retiring \cup {g}
                /\ writerState' = [writerState EXCEPT ![w] = [phase |-> "IDLE", gen |-> 0, key |-> "NONE"]]
                /\ UNCHANGED <<now, ledgerEpoch, nextGen, published, s3Objects,
                               readerHandles, everPublished, retiredGens,
                               staleCommitViolated, epochViolated>>
        ELSE
            \* Weak rule: commits even if ticket is no longer ACTIVE!
            /\ IF ~validTicket
               THEN staleCommitViolated' = TRUE
               ELSE staleCommitViolated' = staleCommitViolated
            /\ tickets' = [x \in (DOMAIN tickets \ {g}) |-> tickets[x]]
            /\ IF published[k].present THEN
                 /\ retiring' = retiring \cup {published[k].gen}
                 /\ retiredGens' = retiredGens \cup {published[k].gen}
               ELSE
                 /\ retiring' = retiring
                 /\ retiredGens' = retiredGens
            /\ published' = [published EXCEPT ![k] =
                               [present |-> TRUE, gen |-> g, expiresAt |-> now + TTL, rev |-> 1]]
            /\ everPublished' = everPublished \cup {<<k, g>>}
            /\ writerState' = [writerState EXCEPT ![w] = [phase |-> "IDLE", gen |-> 0, key |-> "NONE"]]
            /\ UNCHANGED <<now, ledgerEpoch, nextGen, s3Objects, readerHandles, epochViolated>>

\* 8. Conditional 304 revalidation: updates metadata rev ONLY, NEVER extends `expiresAt`!
Revise304(k) ==
    /\ published[k].present
    /\ now < published[k].expiresAt
    /\ published[k].rev < 2
    /\ published' = [published EXCEPT ![k].rev = published[k].rev + 1]
    /\ UNCHANGED <<now, ledgerEpoch, nextGen, tickets, retiring, s3Objects,
                   writerState, readerHandles, everPublished, retiredGens,
                   staleCommitViolated, epochViolated>>

\* 9. Retire a published entry (either TTL expired or capacity eviction).
\*    Makes generation immediately invisible to new lookups BEFORE physical deletion.
RetirePublished(k) ==
    /\ published[k].present
    /\ LET g == published[k].gen IN
        /\ published' = [published EXCEPT ![k] = NoEntry]
        /\ retiring' = retiring \cup {g}
        /\ retiredGens' = retiredGens \cup {g}
    /\ UNCHANGED <<now, ledgerEpoch, nextGen, tickets, s3Objects,
                   writerState, readerHandles, everPublished,
                   staleCommitViolated, epochViolated>>

\* 10. GC physically deletes a retired object from S3, then releases its retiring slot.
GcDeleteRetiring(g) ==
    /\ g \in retiring
    /\ s3Objects' = s3Objects \ {g}
    /\ retiring' = retiring \ {g}
    /\ UNCHANGED <<now, ledgerEpoch, nextGen, published, tickets,
                   writerState, readerHandles, everPublished, retiredGens,
                   staleCommitViolated, epochViolated>>

\* 11. GC reconciles a quarantined UNKNOWN ticket ONLY after its writer is no longer in-flight:
\*     physically deletes any landed S3 object and then releases the quarantined slot.
GcReconcileUnknown(g) ==
    /\ g \in DOMAIN tickets
    /\ tickets[g].state = "UNKNOWN"
    /\ ~WriterInFlightForGen(g)
    /\ s3Objects' = s3Objects \ {g}
    /\ tickets' = [x \in (DOMAIN tickets \ {g}) |-> tickets[x]]
    /\ UNCHANGED <<now, ledgerEpoch, nextGen, published, retiring,
                   writerState, readerHandles, everPublished, retiredGens,
                   staleCommitViolated, epochViolated>>

\* 12. Weak-rule fault: deleting physical S3 object BEFORE retiring from published index!
WeakDeleteBeforeRetire(k) ==
    /\ ~RetireBeforeDelete
    /\ published[k].present
    /\ s3Objects' = s3Objects \ {published[k].gen}
    /\ UNCHANGED <<now, ledgerEpoch, nextGen, published, tickets, retiring,
                   writerState, readerHandles, everPublished, retiredGens,
                   staleCommitViolated, epochViolated>>

\* 13. Weak-rule fault: mixed-version replica with wrong storage_epoch mutates ledger!
WeakStaleEpochWrite ==
    /\ ~CheckEpochOnWrite
    /\ ledgerEpoch' = LocalEpoch + 1
    /\ epochViolated' = TRUE
    /\ UNCHANGED <<now, nextGen, published, tickets, retiring, s3Objects,
                   writerState, readerHandles, everPublished, retiredGens,
                   staleCommitViolated>>

\* 14. Reader opens a generation-pinned handle to an unexpired published entry, or closes it.
OpenReader(r, k) ==
    /\ ~readerHandles[r].open
    /\ published[k].present
    /\ now < published[k].expiresAt
    /\ readerHandles' = [readerHandles EXCEPT ![r] = [open |-> TRUE, key |-> k, gen |-> published[k].gen]]
    /\ UNCHANGED <<now, ledgerEpoch, nextGen, published, tickets, retiring, s3Objects,
                   writerState, everPublished, retiredGens,
                   staleCommitViolated, epochViolated>>

CloseReader(r) ==
    /\ readerHandles[r].open
    /\ readerHandles' = [readerHandles EXCEPT ![r] = NoHandle]
    /\ UNCHANGED <<now, ledgerEpoch, nextGen, published, tickets, retiring, s3Objects,
                   writerState, everPublished, retiredGens,
                   staleCommitViolated, epochViolated>>

\* 15. Wall clock advances (1 tick or jump forward).
AdvanceClock ==
    /\ now < MaxTime
    /\ now' \in (now + 1)..MaxTime
    /\ UNCHANGED <<ledgerEpoch, nextGen, published, tickets, retiring, s3Objects,
                   writerState, readerHandles, everPublished, retiredGens,
                   staleCommitViolated, epochViolated>>

\* 16. Clean terminal stuttering ONLY after bounded horizon is exhausted AND every
\*     in-flight writer, active/unknown ticket, and retiring object has fully drained
\*     (preserves real deadlock detection for any non-drained state!).
HorizonReached ==
    /\ nextGen > MaxGen
    /\ now = MaxTime
    /\ retiring = {}
    /\ DOMAIN tickets = {}
    /\ \A w \in Writers : writerState[w].phase = "IDLE"
    /\ UNCHANGED vars

-----------------------------------------------------------------------------

Next ==
    \/ \E w \in Writers, k \in Keys : Reserve(w, k)
    \/ \E w \in Writers : PutSuccess(w)
    \/ \E w \in Writers : PutLostReply(w)
    \/ \E w \in Writers : PutFailedClean(w)
    \/ \E w \in Writers : HandleUnknownOutcome(w)
    \/ \E g \in DOMAIN tickets : ExpireActiveTicketToUnknown(g)
    \/ \E w \in Writers : Publish(w)
    \/ \E k \in Keys : Revise304(k)
    \/ \E k \in Keys : RetirePublished(k)
    \/ \E g \in retiring : GcDeleteRetiring(g)
    \/ \E g \in DOMAIN tickets : GcReconcileUnknown(g)
    \/ \E k \in Keys : WeakDeleteBeforeRetire(k)
    \/ WeakStaleEpochWrite
    \/ \E r \in Readers, k \in Keys : OpenReader(r, k)
    \/ \E r \in Readers : CloseReader(r)
    \/ AdvanceClock
    \/ HorizonReached

\* Fairness assumptions for liveness: under storage recovery and fair GC scheduling,
\* every retired object and every settled unknown-outcome ticket is eventually reclaimed.
Fairness ==
    /\ \A g \in Gens : WF_vars(GcDeleteRetiring(g))
    /\ \A g \in Gens : WF_vars(GcReconcileUnknown(g))

Spec == Init /\ [][Next]_vars /\ Fairness

-----------------------------------------------------------------------------
(* Safety Invariants *)

TypeOK ==
    /\ now \in 0..MaxTime
    /\ nextGen \in 1..(MaxGen + 1)
    /\ retiring \subseteq Gens
    /\ s3Objects \subseteq Gens
    /\ retiredGens \subseteq Gens

\* 1. Global shard capacity budget is NEVER exceeded.
QuotaNeverExceeded ==
    ChargedSlots <= MaxSlots

\* 2. Every physical object existing in S3 MUST be charged in an authoritative bucket.
NoUnchargedPhysicalObject ==
    s3Objects \subseteq (PublishedGens \cup DOMAIN tickets \cup retiring)

\* 3. Accounting buckets are strictly pairwise disjoint (no double-charging / underflow).
MutuallyExclusiveAccounting ==
    /\ (PublishedGens \cap DOMAIN tickets) = {}
    /\ (PublishedGens \cap retiring) = {}
    /\ (DOMAIN tickets \cap retiring) = {}

\* 4. Every published entry references an actual immutable object present in S3.
PublishedObjectsExistInS3 ==
    PublishedGens \subseteq s3Objects

\* 5. A superseded/quarantined ticket can NEVER publish.
NoStaleTicketCommit ==
    ~staleCommitViolated

\* 6. Once retired, a generation NEVER becomes visible in `published` again.
NoResurrectedGeneration ==
    (PublishedGens \cap retiredGens) = {}

\* 7. Open reader handles always reference a generation actually published for that key.
ReaderNeverMixesGenerations ==
    \A r \in Readers :
        readerHandles[r].open =>
            <<readerHandles[r].key, readerHandles[r].gen>> \in everPublished

\* 8. Mixed-version wrong-epoch replicas never corrupt the shard ledger.
EpochSafety ==
    ~epochViolated /\ ledgerEpoch = LocalEpoch

-----------------------------------------------------------------------------
(* Liveness Properties (under Fairness) *)

\* Every retired physical object is eventually deleted from S3 and its quota slot returned.
EventuallyReclaimsRetiring ==
    \A g \in Gens : (g \in retiring) ~> (g \notin retiring /\ g \notin s3Objects)

\* Every quarantined UNKNOWN ticket whose writer is no longer in-flight is eventually
\* physically reconciled and its quota slot returned under storage recovery & fair GC.
EventuallyReclaimsSettledUnknown ==
    \A g \in Gens :
        (g \in DOMAIN tickets /\ tickets[g].state = "UNKNOWN" /\ ~WriterInFlightForGen(g))
        ~> (g \notin DOMAIN tickets /\ g \notin s3Objects)

=============================================================================

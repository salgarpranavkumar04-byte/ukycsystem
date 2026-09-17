# uKYC — Phase 1A: Sprint 1.2 Plan

**Phase:** 1A — Core Onboarding Skeleton
**Sprint:** 1.2 — Domain, Gates, Scoring and Identity Block (epics P1.3–P1.5)
**Depends on:** `backlog-1a.md`, `sprint-1.1-plan.md` (kernel and crypto, complete)
**Pace assumption:** heavy (6–8 h/day of driven sessions)

Sprint 1.1 built the parts with no domain semantics: the FSM kernel, the applier, the outbox, the
HTTP surface primitives and the crypto library. Sprint 1.2 puts a KYC domain on top of them and ends
at **Gate 1A**.

The shape of the work is deliberately narrow. Everything here is one institution verifying one
customer once. No credential is signed, nothing is presented to a second institution, and no reliance
link exists — those are Phase 1B, and building any of them early would make the gate unassessable.

---

## Sprint Goal

An institution can drive an onboarding session from creation to a recorded decision: checks are
dispatched to deterministic stand-in providers, each produces an immutable evidence record with its
provenance, hard gates are evaluated outside scoring, a deterministic stub score and a versioned
policy produce a decision, and a verified session leaves behind an encrypted, institution-owned
Identity Block. The same inputs produce the same decision, and the audit chain verifies.

## Definition of Ready

- [x] Sprint 1.1 complete: kernel, applier, outbox, auth, idempotency, crypto library
- [x] `trustctl keyring init` can generate development KEKs
- [x] Conformance suite is registry-driven, so new machines are covered on registration
- [x] Integration tests run against local PostgreSQL 18

## Sprint Backlog (execution order)

Batched by dependency. Each batch ends green: `go build`, `go vet`, `go test -race`, `golangci-lint`,
PII lint.

| Batch | Stories | Delivers |
|---|---|---|
| 1 | P1.3 / S1 | Session, Check and Evidence state machines (§30.4–30.6) with generated constraints; schema for sessions, checks, evidence and evidence status events ✅ |
| 2 | P1.3 / S4, S6 | Check attempts and supersession; immutable evidence with mandatory provenance; exhaustion evidence at the attempt cap ✅ |
| 3 | P1.3 / S5 | Provider calls off the transaction path: outbox-driven check workers, leases, timeouts, late-result discard ✅ |
| 4 | P1.3 / S10, S11 | Stand-in providers behind the `dev` build tag, signed responses, nonce echo, PASS/FAIL/UNKNOWN fixtures ✅ |
| 5 | P1.3 / S7, S8, S9 | OVD Record and Raw Document Material as distinct aggregates; streamed encryption; purge by key destruction; `SourceDocumentVerifier` ✅ |
| 6 | P1.4 / S1 | Hard-gate catalogue, evaluated outside scoring ✅ |
| 7 | P1.4 / S2, S3, S4 | `ScoringEngine` contract and `score-stub-v0`: pure, deterministic, versioned, keyed input hash ✅ |
| 8 | P1.4 / S5, S6 | Policy engine from versioned configuration; manual review bounded and supersession rather than mutation ✅ |
| 9 | P1.5 / S1, S2, S3 | Identity Block: append-only versions, encrypted claims, institution-scoped lookup index, cascades ✅ |
| 10 | P1.5 / S4 | Holder biometric reference: consent-gated enrolment, `biometric` KEK, destruction on withdrawal ✅ |
| 11 | P1.3 / S2, S3 | Session orchestration end to end: stage advance, hard-gate short-circuit, `INSUFFICIENT_EVIDENCE`, manual review ✅ |
| 12 | P1.5 / S5 | Gate 1A evidence: end-to-end test, reproducibility, gate checklist, sprint review and retrospective ✅ |

**Practical note on Batch 1.** Evidence is immutable in its *core* and mutable only in its status
projection. The kernel's applier moves state with a conditional `UPDATE`, so the table cannot be
append-only outright; instead a trigger compares every finding column before and after and refuses
any change. It was confirmed load-bearing by disabling it and watching the test fail. ML-derived
evidence types additionally require `model_id`, `model_version` and `weights_digest`; for a document
signature check there is no model, so the design's "mandatory" is read as mandatory where it applies.

**Practical note on Batch 2.** Two kernel changes the domain needed, both caught by tests rather than
by review:

- **Units: several transitions in one transaction.** A completed check and its evidence must commit
  together, which the single-aggregate applier could not do. `Applier.RunUnit` adds that, with audit
  records deferred to the end so chain heads are still locked last and in tenant order. The first
  version still deadlocked **56 times in 120 runs**: deferring audit fixes the head order but not the
  aggregate-row order, and two units taking rows A→B and B→A deadlock regardless. `Unit.Lock` now
  takes every row a unit will transition, sorted canonically, before any transition runs, and
  `ApplyIn` refuses a row that was not locked — so the rule cannot be forgotten by the next caller.
  Without the sort the same test deadlocks 99 times.
- **Replayed creations.** `UNIQUE (aggregate_id, causation_id)` makes a replay a no-op only if the
  replay names the same aggregate. A creation generates its id, so a replay arrives with a new one and
  looks like a first attempt. Sprint 1.1's replay test passed only because its fixture reused a fixed
  id. Migration 000009 adds `domain_events_creation_unique (tenant_id, aggregate_type, causation_id)
  WHERE aggregate_version = 1`, and creations are looked up that way. It is tested on sessions,
  because an aggregate with its own natural key would hide whether the index does anything: with it
  dropped, one command raced ten times created **five** sessions.

Leases are computed by PostgreSQL (`now() + make_interval`), not by the application, so clock skew
cannot expire them early or late (§30.0 rule 6).

**Practical note on Batch 3.** A worker's result is accepted only while that worker still holds the
lease — not merely while the check is `IN_PROGRESS`. Between a lease running out and the sweeper
noticing, the check is still in progress but may be about to be replaced; accepting a result in that
window gives one subject two findings from two attempts. Verified load-bearing: without the guard, a
completion from a worker whose lease had expired was accepted. A discarded late result is written to
the audit chain as `LATE_RESULT_DISCARDED` (outcome `DENIED`) through a new `Applier.Audit` entry
point for accountable events that are not transitions, because silently discarding them would hide a
provider that routinely answers after its deadline. Provider error text is never stored — it is
written by someone else and could carry the value it failed on — only a code.

A defect shipped in the batch 3 commit and was fixed in the next. Workers claimed with the command id
`claim:<check>`, so a rival worker's claim was indistinguishable from a *replay* of the winner's: it
returned success and both workers called the provider (7 of 10 race-detector runs). The claim id now
names the worker, and a worker re-reads the lease before calling out. The batch 3 commit went in with
that test failing because the verification command used `;` rather than gating the commit on the
suite's exit status; commits are now gated. The gate then caught two older flakes on its first runs,
both timing- or probability-dependent assertions rather than defects: a Sprint 1.1 idempotency test
that slept 200 ms and hoped duplicates overlapped (now sequenced deterministically), and a batch 9
stream test asserting a one-byte random plaintext does not appear in ~41 bytes of ciphertext, which
it does about 15% of the time by chance (now applied only from 16 bytes; the other containment
assertions were checked and are below one in a million).

**Practical note on Batch 4.**

- **Signals, not decisions.** Liveness and match stand-ins report a score in parts per million and a
  capture quality; the core's `ThresholdsV0` decides PASS, FAIL or UNKNOWN. Quality is checked first,
  so a badly lit capture of a real person is UNKNOWN(LOW_QUALITY) rather than a failed liveness check.
  The v0 values are explicitly **unvalidated** — chosen to land the fixtures in each class, not
  derived from any error rate — and the version string says so.
- **Two halves per stand-in.** A responder signs its answer under the new
  `ukyc/provider-response/v1` context; the adapter verifies the signature and the nonce echo before
  interpreting anything. A response failing verification is UNKNOWN(RESPONSE_SIGNATURE_INVALID), and a
  validly signed response to a different request is UNKNOWN(RESPONSE_INVALID) — a signature proves who
  sent it, not that it answers this question.
- **The fixture catalogue was extended.** The backlog requires every contract to produce PASS, FAIL and
  UNKNOWN; the design's ten fixtures had no UNKNOWN for biometric auth, match or screening and no FAIL
  for biometric auth. Fixtures 011–014 fill exactly those four gaps, and a test that removed them
  names all four.
- **The fourth control lands in batch 6.** Build tag, `ENV=dev` refusal and `provider_class=STAND_IN`
  are in place and tested; the hard gate rejecting STAND_IN evidence outside dev belongs with the gate
  catalogue.
- **Tagged code has to be run deliberately.** `go test ./...` cannot see anything behind the `dev`
  tag, so `verify.sh` and CI now vet, lint and test a second time with it. Without that step every
  stand-in test would have been silently skipped forever.

Check types use evidence-type names (`LIVENESS`, not `INITIAL_LIVENESS`) because each check produces
exactly one evidence type; a mapping table would add a name and no behaviour.

**Practical note on Batch 5.**

- **The carried custody item is closed.** `custody.UnwrapAudit` writes every unwrap attempt, allowed
  or denied, to the tenant's hash chain as `DEK_UNWRAPPED`. The purpose of use goes into
  `reason_codes` as `USE_<PURPOSE>` so it is queryable, not only covered by the payload digest.
  Unwrap authorizations now carry a tenant id, because a chain is per tenant.
- **Purge order is blob first, key second.** A crash between the two then leaves an unrecoverable key
  for bytes that no longer exist, which is harmless; the reverse would leave unreadable bytes whose
  safety depends on the key being gone everywhere. A failed blob delete stops the purge before the key
  is touched, and was verified load-bearing by letting the purge carry on past it.
- **Document checks run through the worker like any other check.** Signature, integrity and expiry
  are core rules, not external services, but routing them through the same worker gives them the same
  leases, retries and exhaustion semantics. Their evidence inherits the document source's provider
  class, so an expiry check on a stand-in document is still stand-in evidence.
- **`ParseClaims` was silently normalising.** It canonicalised the bytes and read the canonical form,
  so a non-canonical document was accepted. It now byte-compares and refuses, so the claims read are
  exactly the bytes a signature check covers.
- **`applier.Expr`** lets a transition write `now()` in the same `UPDATE` as its state. Needed because
  a CHECK constraint ties `purged_at` to `PURGED`, and time must come from PostgreSQL. Only a
  no-argument function call is accepted, so an expression can never carry data.
- **The trust list is read-only to the runtime role.** Deciding which document issuers are trusted is
  governance; tests seed it through the migrator role.

**Practical note on Batch 6.** The onboarding gates only; the transfer gates in §28.2 are Phase 1B.
Missing evidence is UNKNOWN(`EVIDENCE_MISSING`), never a pass, and an onboarding session with no
identity document cannot pass at all. Identity documents are gated one by one, so a genuine document
cannot carry a forged one. `HG-CAPTURE` requires liveness and match to name the same capture outside
dev; in dev the stand-ins carry no capture, so a missing one is tolerated but differing ones still
fail. `HG-PROV` is the fourth stand-in control. The property test runs 5,000 generated sessions from a
fixed seed and was confirmed load-bearing by letting an UNKNOWN on one document outrank a FAIL on
another — caught at iteration 15.

**Practical note on Batch 7.**

- **Computing and recording are separate.** `Compute` runs the engine outside any transaction, under a
  timeout; `RecordIn` stores the result inside the caller's unit, so batch 11 can commit it with the
  session transition and the decision. A failed gate returns `NOT_SCORED` from `Compute` itself, so
  "the engine is never called" is a property of one function rather than of every caller.
- **Every engine failure is a result, not an error.** A panic, an error, a timeout, an unknown model, a
  score outside 0–1000, a result claiming another model's version, or an engine returning `NOT_SCORED`
  itself all become `ERRORED` with a specific reason. The session always has something to decide on.
- **The kernel needed one change.** A machine could not be created directly into a terminal state, and
  `NOT_SCORED` is born final. The validator now allows creation into initial *or* terminal states and
  still refuses intermediate ones.
- **Scoring has its own digest key** (`digest.PurposeScoring`). The input is a few integers and enums,
  which a bare hash would give away.
- **The database carries the invariants too.**
  - The core columns are immutable by trigger, for every role.
  - A session has at most one current result.
  - `NOT_SCORED` cannot be superseded.
  - Supersession cannot cross sessions: composite foreign keys, added after a mutation showed that the
    service guard was the only thing stopping it.
- **Determinism is pinned three ways:** 1000 in-process runs, a child process, and a committed golden
  file with two cases, one scoring 1000 and one 666. With a single all-passing case the file would pin
  only the ceiling, which almost any rule produces. Bounds use 5000 seeded inputs rather than `rapid`;
  the inputs are small and flat, and a seed number reproduces a failure.
- **Load-bearing tests.** Twelve code mutations, plus disabling the immutability trigger, each broke the
  test meant to catch them. Among them:
  - removing the gate short-circuit
  - a bare SHA-256 input hash
  - unsorted features
  - no natural-key lookup
  - no race retry
  - no output validation
  - UNKNOWN becoming zero
  - a changed stub rule
  - no same-session guard
- **A parity gap closed on the way.** Nothing noticed a machine whose package was missing from the parity
  suite's imports. A reverse check now requires every generated `<table>_<column>_known` constraint to
  belong to a registered machine; deleting the scoring import fails it.

**Practical note on Batch 8.**

- **The policy file is YAML under an embedded JSON Schema,** with the three validation layers described
  in [09 §28.3](09-scoring-and-policy-boundaries.md#283-policy-configuration). Phase 1A configures
  `onboarding.initial` only; the Phase 1B sections are unknown keys and are refused, so nothing from 1B
  can be configured early. The §28.3 example had drifted from the code's check names and is corrected.
- **`Decide` and `Resolve` are pure.** A decision records its §28.4 rule, the gate results, the score
  result, `policy_version` and `policy_digest`. The strictest outcome wins whatever order reasons arrive
  in, and a FAIL that nothing speaks for becomes `MANUAL_REVIEW(UNHANDLED_EVIDENCE_FAILURE)`, judged
  per record rather than per type.
- **The property test found a real batch 6 defect.** A gate decided FAIL by counting reason codes, so a
  FAIL (or UNKNOWN) arriving with no reason code read as PASS. For `HG-DOC-SIG`, which takes its reasons
  from the evidence, a forged signature with no reason code passed the gate. Verdicts now follow results.
  A reasonless FAIL or UNKNOWN gets `DOC_SIG_INVALID` or `REASON_UNSPECIFIED`, and the gate property test
  now generates reasonless evidence; reintroducing the defect fails both suites.
- **Decisions live in their own table.** One standing (`FINAL`) decision per session. Only a
  `MANUAL_REVIEW` outcome can be superseded; the guard gives a 409, and a CHECK constraint also refuses
  it. Composite foreign keys keep score results and superseded decisions inside the session. The core is
  immutable by trigger. A resolution must be recorded by a `REVIEWER` actor, and it must supersede.
- **Tests.**
  - Every §28.4 row, table-driven.
  - The insufficient-evidence map, per reason.
  - 5000 generated sessions: any gate FAIL gives REJECTED whatever the score, and VERIFIED never comes
    with a gate short of PASS, a FAIL anywhere, or an unscored session.
  - 1000 generated reviews: VERIFIED over a failed gate is always refused.
  - Ten direct-SQL attempts, each asserting the exact constraint that refuses it.
- **Mutation checks.** Fifteen code mutations were each caught. The two that first survived were
  "first outcome wins" and a mutation that did not compile; tests now cover order-independent combining.

**Practical note on Batch 9.**

- **Versions are guarded in the database, not only in Go.**
  - An insert into `identity_block_versions` needs a standing VERIFIED decision for the same session and
    must be the block's current version number.
  - The block's version pointer moves by one at a time.
  - A deferred constraint trigger refuses a pointer to a version that was not written in the same
    transaction.
  - Versions are append-only, and ownership and provenance columns are immutable.
  - Disabling the admissibility trigger made its test fail.
- **Stand-in documents carry no names or dates of birth**, by batch 5's design. Block claims therefore
  allow a fixture `subject_token` in place of a legal name, and the lookup index includes it. A stand-in
  block and a real one for the same person would not collide, which is acceptable for fixtures and
  written down.
- **Material change is computed without decryption.** Each version records institution-keyed
  fingerprints per claim. Legal name, date of birth, subject token and the primary document are
  material; address, nationality and a renewed secondary document are not. Re-verifying the same
  documents under new record ids is not a change. A key rotation makes everything count as changed.
- **The CHECK constraints shaped the service.** Several constraints require a value in the same UPDATE
  that changes state: an operational block must have a due date, a suspended block must name its
  suspension, and an ended block must have a retention date.
  - The service generates the suspension id itself rather than waiting for the kernel's event id.
  - The due date and retention date are written as `now()` in that UPDATE, then set to
    `now() + interval` in the same transaction.
- **Cascades.** A dependent interface locks its rows with the block and applies inside the unit, and a
  failing dependent rolls back the block transition. Phase 1A's only real dependent is the biometric
  reference (batch 10); credentials and links are Phase 1B dependents.
  - Reinstatement hands dependents the id of the suspension being ended.
  - Close and revoke from SUSPENDED also carry it.
- **Purge.**
  - Destroys every version's claims key.
  - Drops the lookup index; a CHECK constraint refuses a purged block that keeps one.
  - Schedules the block's sessions' raw documents for purge.
  - Refuses while retention runs or while any of that material is under legal hold.
- **Two Definition of Done items closed.**
  - A schema introspection test flags every column whose name looks like personal data unless it has
    been reviewed with a reason; a planted `identity_blocks.legal_name` column failed it.
  - Lookup indexes and fingerprints differ across institutions for the same person.
- **A down-migration defect, found by a mutation round-trip.** Rolling back 000013 left
  `verification_sessions.block_id` values behind, so re-applying the migration failed on the new foreign
  key and left the database dirty. The down migration now clears them first; the round-trip with blocks
  present has been re-run.
- **Mutation checks.** Twelve code mutations and one trigger mutation were each caught. The legal-hold
  mutation was caught by the material state machine as well as the guard: two layers.

**Practical note on Batch 10.**

- **Onboarding consents had to come first.** Enrollment is conditional on a GRANTED
  `BIOMETRIC_REUSE_ENROLLMENT` consent, and no consent aggregate existed. The onboarding consent types
  (epic P1.3) are built here: grant, consume, revoke, expire, and a dependent interface so that ending a
  consent ends what it permitted. The transfer consent is Phase 1B.
- **Enrollment preconditions are held twice.** The service and a database trigger both require:
  - a current enrollment consent for the session
  - LIVENESS and IDENTITY_MATCH PASS, ACTIVE and `INITIAL_KYC`, on the same capture
  - an INITIAL session whose block is still provisional

  A CHECK constraint makes `LIVE_CAPTURE` the only possible source, so an Aadhaar or document image cannot
  be recorded as one. Disabling the trigger made its test fail.
- **Template handling.** The template is sealed under the `biometric` KEK, and the caller's buffer is
  erased before `Enroll` returns. On destruction the key is shredded and the ciphertext emptied; the
  database refuses a destroyed reference that keeps bytes, and refuses replacing a template at all.
- **The reference is the block's first real dependent.**
  - Activation activates it, unless the consent lapsed, in which case it is discarded and the block
    activates without it.
  - Suspension suspends it, naming the suspension; reinstatement restores only what that suspension
    suspended, and expires it instead if it passed `expires_at` meanwhile.
  - Close and revoke revoke it.
  - Discard and purge destroy it.
- **The liveness engine was not touched.** Templates come from the caller; batch 11 sources them from
  the stand-in. The engine integration is Phase 1B, and its path will be asked for first.
- **Mutation checks.** Fifteen code mutations and one trigger mutation were each caught. One first failed
  only to compile and was redone.

**Practical note on Batch 11.**

- **`onboarding.Orchestrator` drives `ONBOARDING_FULL` sessions**, INITIAL and CDD_REFRESH, through the
  §30.4 table. `Advance` is safe to call from any number of workers: each step is guarded by state and
  version, a finished step replays, and a step another run is finishing reports RACED. Eight
  concurrent advancers plus parallel workers settle on one score, one decision and one block version.
  Transaction boundaries and the effect-step ordering are recorded in
  [10 §30.4](10-state-machines.md#304-verification-session).
- **Pieces added underneath.**
  - Check cancellation and evidence consumption inside a unit.
  - `Checks.Rerun`, for a reviewer's new attempt within the cap.
  - `Blocks.ProvisionIn`, so a session is never created without its block.
  - An optional `cdd_refresh` policy context.
  - A core `DUPLICATE_CHECK` provider that treats a refresh's own block as its own and not a duplicate.
  - Stand-in findings now carry the capture id named in their subject.
- **Two defects found while building.**
  - A document that failed a check no gate covers (a supporting document) would have been marked
    INCONCLUSIVE; it is now REJECTED.
  - A re-score left `review_due_at` set outside review, which the session constraint refuses; it is now
    cleared.
- **Tests use scripted fake providers.** The dependency rules keep stand-ins out of domain packages.
  The scenarios covered:
  - verified with an encrypted active block
  - hard-gate failure with outstanding checks cancelled and no engine call
  - UNKNOWN evidence to review, with four-eyes and resolution
  - a reviewer refused VERIFIED over a gate that failed on re-check
  - a re-score superseding score and decision
  - the same person onboarded twice going to review
  - a CDD refresh appending version 2
  - a frozen policy version
  - cancellation, TTL expiry and review-SLA expiry
  - exhausted attempts ending as insufficient evidence
  - concurrent advancing

  The run with the real stand-ins is batch 12.
- **Mutation checks.** Fifteen mutations were each caught. Two first failed only to compile and were
  redone. An assertion was added first so that "complete a stage with checks outstanding" could not
  survive.
- **Carried.** Orchestrated biometric enrollment waits on the liveness engine contract (Phase 1B; the
  engine path is to be asked for first).

**Practical note on Batch 12.**

- **The E2E suite (`internal/e2e`, dev tag) runs the real stand-ins.** Signatures are checked against
  the trust list and the core rules check integrity and expiry. It covers:
  - E2E-01 (1A variant)
  - reproducibility across two unrelated institutions
  - the fixture catalogue, including T-FR-02, 03 and 05
  - the fourth stand-in control
  - PII scans of events and logs

  It runs in `scripts/verify.sh` and in CI.
- **The log scan first scanned nothing.** The happy path writes no log lines, so the scan covered
  zero bytes. With a fixture whose provider call fails added, the scan found a real leak: the check
  worker logged the provider's raw error text, and a provider's error can echo the subject it was
  asked about. The worker now logs the error classification only, and putting the raw error back
  fails the scan.
- **Forbidden-endpoint check (T-API-02).** It runs over `ukyc.yaml`, with a self-test that each §34.3
  pattern catches the endpoint it names.
- **Gate 1A is not passed.** [`gate-1a-record.md`](gate-1a-record.md) evaluates each item against its
  evidence: five met, three partial, one open. The main gaps are audit checkpoints, a tenant-facing
  API (without which a BOLA suite has nothing to test), T-FR-04 retries, a secret scan, a
  captured-log scan, and the merge with CI green. They were missing from the sprint plans, not skipped
  in them: P1.1 lists audit checkpoints and P1.0 lists handler stubs, and neither sprint plan carried
  them into a batch. [`sprint-1.3-plan.md`](sprint-1.3-plan.md) closes them.

**Why orchestration comes late (batch 11).** The session FSM lands in batch 1 because everything else
hangs off its states, but *driving* it needs checks, evidence, gates, scoring and policy to exist.
Writing the orchestrator first would mean writing it twice.

**Why stand-ins come before OVD (batch 4 before 5).** An OVD record is only interesting if something
produced it. The stand-in document source is what makes the OVD path testable end to end rather than
through hand-made fixtures.

## Definition of Done (Sprint 1.2)

- [x] All batch 1–12 stories complete (orchestrated biometric enrollment carried; see the gate record)
- [x] Every legal transition succeeds and every illegal one is rejected, for **at least two**
      aggregates, both suites generated from the transition tables — this closes the item Sprint 1.1
      carried. Four aggregates, 423 state/trigger pairs, all from the registry
- [x] A hard-gate `FAIL` yields `REJECTED` whatever the score says (property test), and the scoring
      engine is never invoked
- [x] `UNKNOWN` evidence and exhausted attempts produce `INSUFFICIENT_EVIDENCE`, never a pass or a zero
- [x] A retry is a new check row; a `COMPLETED` check produces exactly one evidence record;
      `ERRORED`/`TIMED_OUT` produce none
- [x] An evidence record missing provenance is rejected at insert
- [x] A worker crash yields `TIMED_OUT` via lease expiry and a new attempt; a late result for a
      terminal check is discarded and audited
- [x] `score-stub-v0` is deterministic across 1000 runs and process restarts; `0 ≤ score ≤ 1000`
- [x] No plaintext PII column exists, asserted by schema introspection
- [x] `lookup_index` is not comparable across institutions
- [x] Stand-ins are compiled only under the `dev` build tag and refuse to start unless `ENV=dev`
- [x] Purging raw material destroys the key, after which decryption fails
- [x] End-to-end test: session → stand-in evidence → gates → stub score → policy → decision → active
      encrypted block; identical inputs give identical decisions; the audit chain verifies
- [~] `golangci-lint` 0 issues; PII lint clean — **met locally**; CI green on GitHub not yet shown (branch unpushed)
- [ ] Gate 1A checklist ([16 §44.1](16-phase-boundaries-and-roadmap.md#441-gate-checklists)) green — **not yet**: 5 met, 3 partial, 1 open; see [`gate-1a-record.md`](gate-1a-record.md)
- [x] `docs/phase-status.md` updated

## Out of Scope for Sprint 1.2

Everything in Phase 1B: issuer signing agents, the trust registry, credential issuance, the verifier
module, the holder channel, transfer, delivery, reliance links and the real liveness adapter. The
liveness *contract* is exercised through a stand-in; the engine integration is a Phase 1B epic and
needs the product owner's current engine path before it starts.

Scoring **maths** stays deferred by design. `score-stub-v0` exists to prove the contract, the
determinism and the plumbing — not to be a risk model.

## Risks Carried Into This Sprint

| Risk | Mitigation |
|---|---|
| R-01 scope overrun | This is the largest sprint in Phase 1A. Batch boundaries are review points, and anything Phase 1B-shaped is refused rather than "just stubbed" |
| R-09 crypto defects | The library is done and tested; this sprint only consumes it. Any new primitive is a signal the design was wrong |
| R-11 kernel concurrency defects | The orchestrator is the first real multi-aggregate writer; the lock order from Sprint 1.1 is the thing being tested |
| R-14 stand-in leakage into a real deployment | Build tag plus `ENV` check plus `provider_class=STAND_IN` on every record plus a hard gate outside dev — four independent controls, because one would eventually be bypassed |

## Sprint Review

**Delivered (2026-09-17):** all twelve batches. The commits are 7e79cae, e7519aa, c2d257a, 1241bf3
(fix), f62c5e1 (tooling), 1d79fa8, c34c586, 38220c3, f35d206, 4727deb, 8022d6d, d8045ca, 5c54417, and
batch 12.

- **Epics.** P1.3, P1.4 and P1.5 as far as Gate 1A needs them. That includes onboarding consents and
  the holder biometric reference, and CDD refresh orchestration beyond the original plan.
- **Scale.**
  - 14 migrations.
  - 11 state machines, with 707 state/trigger pairs checked from the tables.
  - 32 packages in the standard test run, plus the stand-in and end-to-end suites under the dev tag.
- **Defects found by the tests written this sprint, in code that had already been committed.**
  - A FAIL with no reason code passed a hard gate (batch 6, found in batch 8).
  - A supporting document that failed a check was marked inconclusive.
  - A re-score broke a session constraint.
  - A down migration left dangling references.
  - The check worker logged provider error text.
  - Supersession could cross sessions (closed with composite keys).
  - The parity suite silently skipped machines it was not told about.
- **Carried into Sprint 1.3.** The open Gate 1A items; see
  [`gate-1a-record.md`](gate-1a-record.md).

## Retrospective

- **What went well.**
  - Mutation checks earned their cost: each batch found at least one test that passed without
    testing anything.
  - Property tests over generated inputs found the gate defect that table tests had missed.
  - Holding invariants in both the service and the database meant every mutation of the Go guard was
    caught a second time.
- **What went badly.**
  - Two epic items (audit checkpoints, handler stubs) fell between the backlog and the sprint plans
    unnoticed until the gate evaluation. Next time, check each epic's scope column against the sprint
    batches when a sprint is planned, not at the gate.
  - The local database was emptied by a mistaken `migrate down`, and a mutation round-trip left it
    dirty once. Both had to be recovered by hand.
- **Change for Sprint 1.3.**
  - Trace every batch to a gate item.
  - Keep `verify.sh` as the only way to commit.
  - Push and run CI on GitHub before the gate review, not after.

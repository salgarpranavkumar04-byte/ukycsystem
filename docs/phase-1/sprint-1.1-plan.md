# uKYC — Phase 1A: Sprint 1.1 Plan

**Phase:** 1A — Core Onboarding Skeleton
**Sprint:** 1.1 — Kernel and Crypto Foundations (epics P1.0–P1.2)
**Depends on:** `backlog-1a.md`
**Pace assumption:** heavy (6–8 h/day of driven sessions)

Phase 1A is split across two sprints rather than one. Sprint 1.1 delivers the foundations that
have no domain semantics (kernel, crypto). Sprint 1.2 builds the domain on top (verification, gates,
scoring stub, policy, Identity Block) and ends at Gate 1A. Splitting here means the riskiest,
most-reused code gets its own review point before domain work multiplies its blast radius.

---

## Sprint Goal

A running service where any aggregate can be driven through a static, table-driven state machine with
optimistic concurrency, writing a domain event and a tamper-evident audit record in the same
transaction, and where sensitive values can be encrypted, signed and committed to using vetted
primitives with golden-vector coverage. No KYC domain logic yet.

## Definition of Ready

- [x] Phase 0 gate passed (2026-09-16)
- [x] ADR-001 accepted; roadmap and tech stack amended
- [x] `backlog-1a.md` written
- [x] `golangci-lint` available locally
- [x] Integration tests run locally. Resolved without Docker: PostgreSQL 18 and Redis are Homebrew
      services on the dev machine, and `scripts/db-bootstrap.sql` creates the four roles. Docker
      Compose remains the CI-equivalent option.

## Sprint Backlog (execution order)

Batched by dependency. Each batch ends green: `go build`, `go vet`, `go test`, `golangci-lint`, PII lint.

| Batch | Stories | Delivers |
|---|---|---|
| 1 | P1.0 / S1–S5 | Contract corrections CR1–CR7, codegen freshness check, depguard, PII lint, image alignment ✅ `a73d704` |
| 2 | P1.0 / S6–S7 | Backlog and sprint plan; local tooling parity (this batch) |
| 3 | P1.1 / S1, S14 | Typed identifiers; migration tooling for Phase 1A; DB roles and append-only trigger helpers |
| 4 | P1.1 / S2, S3, S6 | FSM engine: static tables with start-up validation, structured rejection of illegal transitions, actor gating, generated `CHECK` constraints and a schema parity test. First real machine (Institution, §30.1) ✅ |
| 5 | P1.1 / S4, S5, S7, S8 | The applier: optimistic concurrency, command idempotency, domain events and the per-tenant hash-chained audit record, all in one transaction ✅ |
| 6 | P1.1 / S9–S10 | Transactional outbox, leased workers, backoff, dead-letter, documented lock ordering ✅ |
| 7 | P1.1 / S11–S13 | Idempotency-Key store, tenant API-key auth with roles, deny-by-default authorization, shared error model wired through the HTTP layer ✅ |
| 8 | P1.2 / S1–S2 | Strict JSON + JCS with RFC 8785 vectors; Ed25519 with RFC 8032 vectors; domain-separated signing object ✅ |
| 9 | P1.2 / S3–S7 | AES-256-GCM envelope with split AAD, STREAM chunking, `KeyProvider` + local keyring, rotation/rewrap, purpose-of-use authorisation and audit ✅ |
| 10 | P1.2 / S8–S9 | Per-claim salted commitments; keyed HMAC digests and institution-scoped indexes ✅ |
| 11 | — | Sprint review: negative tests for each depguard rule, chain-verification tool, retrospective ✅ |

**Practical note on Batch 3.** Database roles and append-only triggers are specified in P1.0 but land
here, because roles and grants need tables to grant on. Creating them empty in P1.0 and granting later
would split one change across two batches for no benefit.

**Practical note on Batch 5.** Two deviations from [10 §30.0](10-state-machines.md#300-kernel-rules-and-legend),
both deliberate:

- The kernel rules list effects before the state write. They run *after* the domain event instead, so
  they can reference its `event_id` — which the outbox row in batch 6 needs. Same transaction either
  way, so the atomicity guarantee is unchanged.
- The audit record is written last, after effects, so the tenant's chain head is locked for the
  shortest possible part of the transaction. That also fixes the lock order: aggregate rows are always
  taken before the chain head, and nothing holding the head goes on to wait for an aggregate row, so
  the two cannot form a cycle.

`audit_records.model_versions` was added to migration 000004 while writing this batch; §32.2 lists it
and the first draft of the table omitted it.

**Practical note on Batches 9 and 10.**

- **No record, no key.** An unwrap whose audit record cannot be written is refused, and the provider
  cannot be constructed without an audit sink at all. An attacker who can break the audit store would
  otherwise get unlogged decryption, which is the best position to be in.
- **Denials are audited as carefully as successes,** with a reason code naming the rule that refused.
  A run of denials is what attempted misuse looks like, and it is invisible if only successes are
  recorded.
- **Stream framing.** Each chunk's nonce carries the object's random prefix and the chunk counter, and
  each chunk's AAD carries its index and whether it is the last. An empty file still gets one final
  chunk, so "empty" and "truncated to nothing" are different. The chunk-length field is attacker-
  controlled and is bounded before anything is allocated.
- **One keyed-digest implementation.** `applier.StaticKeys` is gone; the applier's `Keys` port now
  takes a plain string purpose, which `digest.Keyring` satisfies directly. Batch 5 introduced the
  placeholder deliberately and this is where it was meant to be replaced.
- **The keyring is honest about what it is.** It refuses `ENV=prod`, refuses group- or world-readable
  key files, and `trustctl keyring init` prints a warning saying a key on the application's own
  filesystem is not custody.

**Practical note on Batch 8.** Both vector suites are vendored from their authoritative sources
(`testdata/*/SOURCE.md` records where and when), so the suite runs offline and an upstream change
cannot silently alter what this repository claims to pass.

- **Two profiles, deliberately.** `Strict` is what the system signs and verifies with: RFC 8785 plus
  no duplicate keys, no floats, integers bounded by 2^53, no nulls, no unpaired surrogates, bounded
  depth and size. `RFC8785` is plain JCS and exists only so the published vectors can be run —
  nothing signs under it. The published float suite therefore runs against `RFC8785`, and a separate
  test asserts `Strict` rejects every number in it. Forbidding floats outright is the design's own
  answer to JCS's number pitfalls, so implementing ECMAScript number serialisation was still needed
  for conformance but is a path no signed artefact takes.
- **Key ordering is by UTF-16 code unit, not by byte.** A code point above U+FFFF encodes in UTF-16
  as a surrogate pair starting at 0xD800, so it sorts *below* U+E000–U+FFFF, while its UTF-8 bytes
  sort above them. The published `weird.json` vector contains exactly that case and fails under byte
  ordering.
- **`internal/kernel/canonical` is gone.** Batch 5 left it as a seam for this work; the applier now
  calls `canonjson` directly, so there is one canonicaliser rather than a wrapper around it.

**Practical note on Batch 7.** Three decisions and one correction:

- **Argon2id parameters.** 19 MiB, two passes, four lanes — OWASP's recommended memory, measured at
  5 ms on the dev machine. The first attempt used 64 MiB and measured 20 ms, which made the auth path
  a denial-of-service amplifier: the unknown-prefix path deliberately does the same work, so an
  unauthenticated caller could force that cost per request. The attack a slow KDF defends against is
  an offline guess at a stolen hash, and a 256-bit random secret is not guessable at any work factor,
  so the hashing is defence in depth rather than the thing protecting the account. **Phase 2 should
  add a short-lived verification cache**, which removes the per-request cost entirely and is the
  proper fix.
- **Key encoding.** Key parts are base32, not base64. Base64's URL alphabet includes the underscore,
  which is the key's field separator, so roughly one key in twenty split into the wrong number of
  parts — an intermittent failure that reads as a corrupt key. Caught by the store tests.
- **Authentication failures are identical to each other but not to "no credential".** Which half of a
  presented key was wrong is a fact about which keys exist, so every presented-credential failure
  returns the same body. A request with no `Authorization` header at all is told so plainly: it
  reveals nothing, and a distinct message there is what tells a developer what they forgot.
- **Applier correction.** A command overtaken by a concurrent replay of itself failed with
  `CONFLICT` or `ILLEGAL_TRANSITION` instead of returning the original outcome. The batch-5 recovery
  only handled the unique violation, which is just one of the three ways a loser can fail. Recovery
  now runs after any failure: a command id is unique per aggregate, so finding its event is proof the
  command ran, whatever this attempt hit.

**Practical note on Batch 6.** Three things the design left open, decided here:

- **Ordering.** The claim query picks the oldest rows, but `RETURNING` has no defined order, so the
  worker sorts each batch. A single worker is therefore strict FIFO within a topic; across workers
  there is no ordering guarantee and handlers must not assume one.
- **Attempts are counted at claim, not at failure.** A worker that dies mid-handler still burns an
  attempt, so a message that reliably kills its handler reaches the dead-letter table instead of
  being retried forever.
- **Topic routing.** A worker claims only the topics it handles, so an unrouted message waits for the
  worker that owns it rather than being claimed and burned by one that cannot handle it.

Every applied transition publishes on its aggregate's own topic without the caller asking. A
committed state change whose consumers never hear about it is the failure the outbox exists to
prevent, so it is not left to a caller to remember.

**Practical note on Batches 4 and 5.** Optimistic concurrency (S4) and command idempotency (S5) moved
from batch 4 to batch 5. Both are properties of *applying* a transition, and applying one writes the
domain event and audit record in the same transaction, so implementing them apart from batch 5 would
have meant building the write path twice. Batch 4 is therefore the pure machine: legality, actors and
the schema constraint that mirrors it.

## Definition of Done (Sprint 1.1)

- [x] All Batch 1–11 stories complete
- [~] Every legal transition succeeds and every illegal one is rejected, with both suites generated
      from the transition tables. **One aggregate, not two.** The suite is driven by the machine
      registry rather than written per aggregate, so the second is covered the moment it registers;
      Sprint 1.1 is kernel-only and the domain aggregates arrive in Sprint 1.2. Building a second
      aggregate now to satisfy the wording would have meant implementing Sprint 1.2 scope early.
- [x] Concurrency test: N goroutines competing on one aggregate produce exactly one winner, no lost update
- [x] Atomicity test: a fault injected between the state write and the audit write rolls back everything
- [x] Audit chain verification detects a modified row and a deleted row
- [x] Append-only triggers reject `UPDATE`, `DELETE` and `TRUNCATE` for the runtime role
- [x] RFC 8785 and RFC 8032 vectors pass
- [x] Encryption negative suite passes: modified ciphertext, nonce, tag, wrong key, AAD swap across rows
      and tenants, chunk reorder and truncation
- [x] `KeyProvider` refuses to start when `ENV=prod`; no key material in the database, logs or errors
- [x] Each depguard rule proven by a negative test that fails the build when violated
- [x] `golangci-lint` 0 issues; PII lint clean; CI green
- [x] `docs/phase-status.md` updated

## Out of Scope for Sprint 1.1

Deferred to Sprint 1.2: verification sessions, checks, evidence, OVD, stand-in providers, hard gates,
scoring stub, policy engine, Identity Block, biometric reference.

Deferred to Phase 1B: signing agents, trust registry, issuance, verifier module, holder channel,
transfer, delivery, reliance links, liveness adapter.

## Risks Carried Into This Sprint

| Risk | Mitigation |
|---|---|
| ~~R-03 no Docker locally~~ | Closed 2026-09-16: native Homebrew PostgreSQL 18 and Redis give a local integration loop |
| R-09 crypto implementation defects | Golden vectors before use; negative suites; external review before Phase 2 |
| R-11 kernel concurrency defects | Property tests over random command sequences; documented lock ordering; deadlock soak test |
| R-01 scope overrun | Batch boundaries are review points; anything domain-shaped is pushed to Sprint 1.2 |

## Sprint Review

**Delivered.** Epics P1.0, P1.1 and P1.2 in eleven batches.

| Area | What exists now |
|---|---|
| Kernel | Typed identifiers; static FSM tables with start-up validation and generated `CHECK` constraints; the applier (optimistic concurrency, command idempotency, domain events, hash-chained audit, outbox — one transaction); transactional outbox with leased workers, backoff and dead-letter; documented lock order |
| HTTP | Argon2id tenant API keys with roles and institution capabilities; deny-by-default authorization; PostgreSQL Idempotency-Key store; one error shape for every non-2xx response |
| Crypto | RFC 8785 canonical JSON under a strict profile; Ed25519 over domain-separated signing objects; AES-256-GCM envelope with split AAD and STREAM chunking; `KeyProvider` with local keyring, rewrap rotation, purpose-of-use authorisation and audit; per-claim salted commitments; keyed digests and institution-scoped indexes |
| Tools | `migrate` (up/down/steps/version/force); `trustctl keyring init`; `trustctl audit verify` |
| Schema | Seven migrations: tenancy and roles, FSM constraint naming, events and audit, outbox, idempotency, wrapped DEKs |

**Evidence for the Definition of Done.** Each of these was also confirmed to *fail* when the property
it tests is removed, because a test that passes either way proves nothing:

| Claim | Evidence |
|---|---|
| Exactly one winner under concurrency | Ten goroutines racing one aggregate; plus a deterministic guard-barrier test forcing a stale-version write. Both fail with the version predicate removed |
| Atomicity | A fault injected between the state write and the audit write leaves no row, no event, no outbox message and an unmoved chain head |
| Command idempotency | A replay returns the original outcome; eight concurrent replays apply once. Both fail with the recovery path removed |
| Tamper evidence | `trustctl audit verify` named the exact altered record after a row was rewritten with the trigger disabled, and passed again after restore |
| Append-only | The runtime role cannot `UPDATE` or `DELETE` `audit_records`, `domain_events`, `outbox_dead_letters` or `outbox_consumer_progress` |
| RFC 8785 | All six published vectors, vendored from the reference repository |
| RFC 8032 | All five §7.1 vectors, extracted from the RFC text |
| Encryption negative suite | Modified ciphertext, nonce and tag; wrong key; AAD moved across row, field, object type, tenant, institution and schema version; chunk reorder, drop, truncation and extension |
| `KeyProvider` refuses prod | Construction fails for any casing of `prod`; group- or world-readable key files are refused |
| Depguard | All three rules violated deliberately in one lint run; each fired by name |

**Deviations from the design, all recorded in the practical notes above.** Effects run after the
domain event rather than before the state write, so they can reference the event id. The audit record
is written last, which also fixes the lock order. Argon2id runs at 19 MiB rather than 64, because the
first parameter set made authentication a denial-of-service amplifier.

**Not done, and why.** The exhaustive transition suite covers one aggregate, not the two the DoD
asks for. It is registry-driven, so the second is covered automatically when Sprint 1.2 registers it;
building one now would have meant implementing Sprint 1.2 scope early.

## Retrospective

**What worked.**

- *Writing the negative test before believing the positive one.* Five properties that looked proven
  were only proven after the guard was removed and the test was watched to fail: the version
  predicate, the idempotency recovery, the §34.5 parity check, the depguard rules and the audit
  chain. One of them — replay recovery — was genuinely broken and passing.
- *Integration tests against real PostgreSQL rather than fakes.* Every defect found in this sprint
  came from the database behaving like a database: `RETURNING` has no defined order, Go duration
  strings are not intervals, a concurrent loser can fail three different ways.
- *Vendoring the conformance vectors.* The suite runs offline and an upstream change cannot silently
  alter what the repository claims to pass.

**What to change.**

- *Parameters need measuring, not choosing.* Argon2id at 64 MiB was picked because it sounded
  cautious and turned out to be a per-request denial-of-service amplifier. Benchmarking it took two
  minutes and changed the decision. Anything on a request path gets measured from now on.
- *Alphabets and separators need checking together.* Base64's URL alphabet contains the character
  used as the API key's field separator, so roughly one key in twenty was malformed. It reads as
  corruption rather than as a bug, and only an integration test across many keys found it.
- *`-race` changes timing enough to be a different test run.* The replay defect appeared only under
  the race detector. Running the suite both ways before claiming a batch is done is now the habit.

**Carried into Sprint 1.2.**

| Item | Why |
|---|---|
| A verification cache in front of Argon2id | 5 ms and 19 MiB per authenticated request is survivable, not good. Phase 2 item, recorded so it is not forgotten |
| Second aggregate for the transition suite | Arrives with the domain work; the suite already covers it |
| Wiring `keyprovider.AuditSink` to the real audit chain | The port exists and is enforced; the implementation that writes `DEK_UNWRAPPED` into `audit_records` belongs with the domain services that unwrap |
| Outbox workers wired into service start-up | The worker is built and tested; nothing yet publishes, because nothing yet consumes |

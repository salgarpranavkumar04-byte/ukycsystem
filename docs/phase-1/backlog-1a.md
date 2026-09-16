# uKYC — Phase 1A: Backlog

## Epics → Features → User Stories → Acceptance Criteria

**Phase:** 1A — Core Onboarding Skeleton (single institution)
**Depends on:** Phase 0 (gate passed 2026-09-16), [ADR-001](adr/ADR-001-advanced-phase-1-core.md) accepted
**Design baseline:** this package; canonical states in [10-state-machines.md](10-state-machines.md)
**Feeds into:** `sprint-1.1-plan.md`

Two notes carried over from the Phase 0 backlog:

- **Granularity stops at User Story + Acceptance Criteria.** Tasks are tracked per story during
  implementation, not pre-written here.
- **"Reviewed" for a team of one** means self-review via diff plus green CI, not third-party approval.

Scope discipline: anything not listed here is Phase 1B or later. If a story seems to need a Phase 1B
capability (issuer signing, trust registry, transfer, consent-for-disclosure, reliance links), the
correct move is a stub interface plus a note, not an implementation.

---

## Epic P1.0 — Gate and Contract Preparation

### Feature P1.0.1 — Shared contract corrections

- **S1.** As an implementer, I want the six Phase 0 entity shapes corrected so Phase 1A can express real
  decisions, provenance and audit.
  **AC:** CR1–CR7 of [12 §34.6](12-api-contract.md#346-phase-0-contract-corrections) applied; spec is
  valid OpenAPI 3.1 with no `nullable` keyword; `go generate` produces Go types for every schema;
  `go build` and `go vet` clean. ✅ *Done (`a73d704`).*
- **S2.** As an implementer, I want generated code to be provably in sync with the spec.
  **AC:** CI regenerates and fails if `generated/` differs; `generate.go` has no machine-specific
  absolute path. ✅ *Done (`a73d704`).*

### Feature P1.0.2 — Guard rails

- **S3.** As a reviewer, I want architectural boundaries enforced by the build, not by memory.
  **AC:** `depguard` rules fail the build if `internal/verifier` imports domain, HTTP or database
  packages; if anything outside `crypto/keyprovider` reads secrets from disk; or if `internal/domain`
  imports a concrete provider adapter. ✅ *Config done (`a73d704`); rules bite once those packages exist —
  a negative test per rule is required in P1.1/P1.2.*
- **S4.** As a reviewer, I want PII-shaped fields blocked from PII-free surfaces automatically.
  **AC:** `scripts/lint-pii.py` fails on a denylisted property in an audit/event/notice schema or a
  logging key in a sensitive package; runs in CI; verified against an injected violation. ✅ *Done (`a73d704`).*
- **S5.** As a developer, I want local infrastructure to match the approved stack.
  **AC:** Compose and CI use PostgreSQL 18 and Valkey 9. ✅ *Done (`a73d704`).*

### Feature P1.0.3 — Planning artefacts

- **S6.** As the product owner, I want a Phase 1A backlog and sprint plan in the repo before code lands.
  **AC:** this file plus `sprint-1.1-plan.md`, both referenced from `docs/phase-status.md`.
- **S7.** As a developer, I want local tooling parity with CI.
  **AC:** `golangci-lint` runs locally (installed 2026-09-16); Docker Desktop installation recorded as
  an open item, since integration tests otherwise run only in CI.

---

## Epic P1.1 — Kernel

The foundation every later epic plugs into. Nothing domain-specific belongs here.

### Feature P1.1.1 — Typed identifiers and shared primitives

- **S1.** As a developer, I want type-safe, prefixed domain identifiers so an id of one kind cannot be
  passed where another is expected.
  **AC:** UUIDv7 generation; distinct Go types per aggregate with prefixes per
  [01 §6.2](01-overview-scope-principles.md#62-identifiers); parse and format round-trip; a wrong-prefix
  parse returns an error; passing a `SessionID` where a `CheckID` is expected fails to compile.

### Feature P1.1.2 — FSM engine

- **S2.** As a developer, I want state machines declared as static tables so transition legality is
  centralised and testable.
  **AC:** `Transition{From []S, To S, Trigger, Actors, Guard, Effects, Event, Audit}`; tables are Go
  values, not configuration; a table with a duplicate `(From, Trigger)` pair fails at init.
- **S3.** As an operator, I want illegal transitions rejected with a structured error, never a silent
  no-op.
  **AC:** `ILLEGAL_TRANSITION` (409) for an undefined `(state, trigger)`; `PRECONDITION_FAILED` (422)
  with a reason code when a guard rejects; neither writes any row.
- **S4.** As a developer, I want concurrent transitions to be safe.
  **AC:** optimistic concurrency via `UPDATE … WHERE id=$1 AND version=$2`; zero rows updated yields a
  retryable `CONFLICT`; a test with N goroutines competing on one aggregate shows exactly one winner and
  a final version of initial+1.
- **S5.** As a developer, I want duplicate commands to be idempotent.
  **AC:** every command carries a `command_id`; `domain_events` has a unique `(aggregate_id, command_id)`;
  a replayed command returns the original outcome and writes no second event.
- **S6.** As a reviewer, I want the database to reject states the code does not know.
  **AC:** `CHECK` constraints generated from the Go tables; a test asserts the constraint set matches the
  table set for every aggregate.

### Feature P1.1.3 — Events, audit chain and outbox

- **S7.** As an auditor, I want every state change to produce a domain event and an audit record in the
  same transaction as the change.
  **AC:** state change + `domain_events` + `audit_records` + `outbox` commit atomically; a fault injected
  after the state write and before the audit write rolls back everything.
- **S8.** As an auditor, I want the audit trail to be tamper-evident and PII-free.
  **AC:** per-tenant gapless `seq`; `record_hash = SHA-256(prev_hash ‖ seq ‖ canonical core fields)`;
  payload stored only as a keyed HMAC with `audit_key_version`; chain verification detects any modified
  or deleted row; append-only enforced by trigger so `UPDATE`/`DELETE` raise.
- **S9.** As a developer, I want asynchronous work dispatched without a broker.
  **AC:** outbox rows claimed with `FOR UPDATE SKIP LOCKED`; at-least-once delivery; consumers idempotent
  by `event_id`; exponential backoff; dead-letter after 20 attempts; two concurrent workers never process
  the same row.
- **S10.** As an operator, I want cross-aggregate transactions to avoid deadlock.
  **AC:** documented lock order `(tenant_id, aggregate_type_rank, id)`; audit chain heads locked in
  ascending `tenant_id`; a concurrent cross-tenant test produces no deadlocks over a sustained run.

### Feature P1.1.4 — API surface primitives

- **S11.** As an API client, I want mutating requests to be safely retryable.
  **AC:** `Idempotency-Key` required on mutating endpoints; records stored in PostgreSQL scoped to
  `(tenant, principal, route)` with the request hash; the same key with a different body returns
  `422 IDEMPOTENCY_KEY_REUSED`; a replay returns the original response.
- **S12.** As an institution, I want authenticated, tenant-scoped access.
  **AC:** API keys hashed with Argon2id plus a lookup prefix; roles `onboarding`, `reviewer`,
  `issuer_admin`, `relier`, `audit_reader`; deny-by-default authorization decisions; any resource of
  another tenant returns `404`, identical to a non-existent id.
- **S13.** As an API client, I want one consistent error shape.
  **AC:** every non-2xx response is `ErrorResponse`; codes per
  [12 §34.5](12-api-contract.md#345-error-codes); `request_id` echoed from `X-Request-Id` or generated;
  `details` never carries personal data.

### Feature P1.1.5 — Database foundations

- **S14.** As a security reviewer, I want the runtime role unable to rewrite history.
  **AC:** `ukyc_migrator` owns DDL; `ukyc_app` has DML on mutable tables but only `INSERT`/`SELECT` on
  append-only tables; triggers block `UPDATE`/`DELETE`/`TRUNCATE` there; a test asserts each.

---

## Epic P1.2 — Crypto Library

No domain logic. Vetted primitives only, with golden vectors.

### Feature P1.2.1 — Canonical JSON

- **S1.** As a verifier, I want one byte-exact representation per document.
  **AC:** RFC 8785 JCS implementation passing the published test vectors; duplicate keys rejected;
  floats rejected; integers bounded by 2^53; NFC normalisation applied at assembly only; a verifier
  re-canonicalises and byte-compares, rejecting non-canonical input.

### Feature P1.2.2 — Signatures

- **S2.** As an issuer, I want detached signatures over domain-separated payloads.
  **AC:** Ed25519 per RFC 8032 with published vectors; signing object is
  `{ctx, hdr{typ, issuer, key_id, alg}, payload}`; a signature made for one `ctx` fails verification
  under another; header fields are inside the signed bytes.

### Feature P1.2.3 — Encryption

- **S3.** As a data owner, I want sensitive payloads encrypted with context binding.
  **AC:** AES-256-GCM with a 96-bit random nonce per operation; split AAD per
  [07 §22.4](07-encryption.md#224-envelope-format); ciphertext moved to another row, field, tenant or
  object type fails to decrypt; a modified ciphertext, nonce or tag fails; `crypto/rand` failure fails
  closed.
- **S4.** As a data owner, I want large files encrypted without loading them into memory.
  **AC:** STREAM chunking at 64 KiB; chunk reorder, truncation and extension all fail.
- **S5.** As an operator, I want key custody behind an interface so Phase 2 can swap it.
  **AC:** `KeyProvider` with wrap, unwrap, rewrap and current-KEK; a local keyring implementation reading
  `SECRETS_PATH/keyring/<institution>/<purpose>/v<N>.key` with mode `0400`; refuses to start when
  `ENV=prod`; `trustctl keyring init` generates keys; no key material in the database, logs or errors.
- **S6.** As an operator, I want KEK rotation without re-encrypting data.
  **AC:** rewrap updates wrapped DEKs only; ciphertext stays decryptable; the old KEK is destroyed only
  when no wrapped DEK references it.
- **S7.** As a security reviewer, I want every decryption authorised and audited.
  **AC:** unwrap requires a purpose of use from [07 §22.7](07-encryption.md#227-decryption-authorization);
  a mismatched purpose or principal is denied; every unwrap writes `DEK_UNWRAPPED` with no plaintext.

### Feature P1.2.4 — Commitments and keyed digests

- **S8.** As a privacy reviewer, I want commitments that resist dictionary attack.
  **AC:** per-claim 128-bit salts; `SHA-256("ukyc-claim-v1" ‖ 0x00 ‖ salt ‖ JCS([name, value]))`;
  disclosing one claim does not allow recomputing another's commitment; a wrong salt fails.
- **S9.** As an auditor, I want payload digests that cannot be brute-forced.
  **AC:** HMAC-SHA-256 with versioned keys for audit and event payload digests and for
  institution-scoped lookup indexes; values differ under different keys.

---

## Epic P1.3 — Verification and Stand-Ins

### Feature P1.3.1 — Verification session lifecycle

- **S1.** As an institution, I want to run an onboarding session through its stages.
  **AC:** FSM per [10 §30.4](10-state-machines.md#304-verification-session) for `ONBOARDING_FULL`
  (`INITIAL`, `CDD_REFRESH`); the check plan is frozen at creation; every legal transition succeeds and
  every illegal one is rejected, both generated from the table.
- **S2.** As a compliance reviewer, I want a failed hard gate to stop the session immediately.
  **AC:** hard-gate `FAIL` moves the session straight to `DECISION_MADE` with `ScoreResult` status
  `NOT_SCORED` and a `REJECTED` decision carrying the gate's reason code; outstanding checks become
  `CANCELLED`; the scoring engine is never invoked.
- **S3.** As a compliance reviewer, I want unresolved evidence handled explicitly, never as a pass or a
  zero.
  **AC:** `UNKNOWN` or exhausted attempts produce `INSUFFICIENT_EVIDENCE` at decision time, mapped by
  policy; `MANUAL_REVIEW` is non-terminal and resolves to `VERIFIED` or `REJECTED`, or expires on SLA.

### Feature P1.3.2 — Checks and evidence

- **S4.** As a developer, I want attempts and results modelled separately.
  **AC:** a retry is a new check row with `attempt_no + 1` and `supersedes_check_id`; a `COMPLETED` check
  produces exactly one evidence record; `ERRORED`/`TIMED_OUT` produce none; at the attempt cap the core
  writes `UNKNOWN(PROVIDER_UNAVAILABLE)`.
- **S5.** As an operator, I want provider calls off the transaction path.
  **AC:** checks are created `REQUESTED` with an outbox row; a worker leases, calls with a timeout, and
  records the outcome in a new transaction; a worker crash yields `TIMED_OUT` via lease expiry and a new
  attempt; a late result for a terminal check is discarded and audited.
- **S6.** As a risk owner, I want every evidence record to carry its provenance.
  **AC:** `provider_class`, provider and model identifiers, `weights_digest`, `thresholds_version` and a
  keyed `input_digest` are mandatory; a record missing provenance is rejected at insert.

### Feature P1.3.3 — OVD and raw material

- **S7.** As an institution, I want verified documents separated from their raw bytes.
  **AC:** OVD Record and Raw Document Material are distinct aggregates with the FSMs in
  [10 §30.7–30.8](10-state-machines.md#307-ovd-record); purging bytes does not change the verification
  record.
- **S8.** As a data owner, I want documents encrypted from the first byte and purged by key destruction.
  **AC:** uploads stream into chunked AES-256-GCM; no plaintext touches disk; purge deletes the blob and
  destroys the wrapped DEK, after which decryption fails; a blob-delete failure leaves the material in
  `PURGE_PENDING` and retries.
- **S9.** As a verifier, I want source-document signatures checked against a separate trust list.
  **AC:** `SourceDocumentVerifier` validates against `DOCUMENT_ISSUER` keys only; invalid signature or
  untrusted issuer is a hard-gate `FAIL`; an unavailable trust list is `UNKNOWN`, not a failure.

### Feature P1.3.4 — Stand-in providers

- **S10.** As a developer, I want deterministic stand-ins for every provider contract.
  **AC:** DigiLocker-like signed documents, UIDAI-like biometric authentication, liveness plus 1:1 match,
  and screening; the fixture catalogue in
  [03 Stand-In Providers](03-verification-ovd-evidence.md#stand-in-providers) covers PASS, FAIL and
  UNKNOWN for each contract; responses are signed and echo their nonce.
- **S11.** As a security reviewer, I want stand-ins impossible to use outside development.
  **AC:** compiled only under the `dev` build tag; refuse to start unless `ENV=dev`; every resulting
  evidence record is `provider_class=STAND_IN`; a hard gate rejects it when `ENV != dev`; no fixture uses
  a real-looking national identifier format.

---

## Epic P1.4 — Hard Gates, Scoring Contract, Policy

### Feature P1.4.1 — Hard gates

- **S1.** As a compliance owner, I want security assertions evaluated outside scoring.
  **AC:** the catalogue in [09 §28.2](09-scoring-and-policy-boundaries.md#282-hard-gate-catalogue) is
  implemented for onboarding; a property test shows that any gate `FAIL` yields `REJECTED` regardless of
  any score value.

### Feature P1.4.2 — Scoring contract and stub

- **S2.** As an architect, I want the scoring engine replaceable without touching the domain.
  **AC:** `ScoringEngine` interface with `ScoringInput v1`/`ScoreResult v1`; `Score` is pure — no clock,
  randomness or I/O; swapping implementations needs no schema, FSM or API change.
- **S3.** As an auditor, I want reproducible scoring output.
  **AC:** `score-stub-v0` is deterministic across 1000 runs and process restarts; `0 ≤ score ≤ 1000`
  (property test); versions and a keyed `input_hash` persisted; stored results never change when a new
  engine version is registered.
- **S4.** As an operator, I want scoring failures handled explicitly.
  **AC:** each invalid-input class yields its specific `ERRORED` reason; policy maps `ERRORED` to
  `MANUAL_REVIEW`; there is no default score anywhere.

### Feature P1.4.3 — Policy engine

- **S5.** As an institution, I want decisions driven by versioned configuration.
  **AC:** policy file validated against a schema; unknown gate ids and non-finite values rejected; every
  `Decision` records `policy_version` and `policy_digest`; `Decide` is pure and table-driven tests cover
  every rule row.
- **S6.** As a reviewer, I want manual review bounded.
  **AC:** a reviewer may resolve to `VERIFIED` or `REJECTED` with reason codes; resolving to `VERIFIED`
  with a failed hard gate is rejected by a guard; the resolution supersedes the prior decision rather
  than mutating it.

---

## Epic P1.5 — Identity Block and Holder Biometric Reference

### Feature P1.5.1 — Identity Block

- **S1.** As an institution, I want a versioned identity anchor I solely own.
  **AC:** FSM per [10 §30.9](10-state-machines.md#309-identity-block); versions are append-only; a CDD
  refresh appends a version while the block stays `ACTIVE`; there is no `UPDATED` state.
- **S2.** As a data owner, I want block claims encrypted and free of cross-institution identifiers.
  **AC:** claims stored as a C3 envelope under the owner's `pii` KEK; no plaintext PII column exists
  (asserted by schema introspection); `subject_reference` is random and institution-scoped; the
  `lookup_index` uses an institution-scoped HMAC key and is not comparable across institutions.
- **S3.** As a compliance owner, I want lifecycle changes to cascade correctly.
  **AC:** the cascade table in [02 §7.4](02-identity-blocks-and-reliance-graph.md#74-lifecycle-and-cascades)
  is implemented and tested for suspend, reinstate, close and revoke; a rejected session discards the
  provisional block and destroys any enrolled reference.

### Feature P1.5.2 — Holder biometric reference

- **S4.** As a holder, I want my face template stored only if I consent to reuse, and destroyed when I
  withdraw.
  **AC:** enrollment requires `BIOMETRIC_REUSE_ENROLLMENT` consent plus liveness and identity-match
  `PASS` on the same capture; template encrypted under the `biometric` KEK; revocation or expiry
  destroys the key; capture material is destroyed after evaluation; never sourced from an Aadhaar image.

### Feature P1.5.3 — Gate 1A evidence

- **S5.** As the product owner, I want the end-to-end flow demonstrable and reproducible.
  **AC:** E2E test drives session → stand-in evidence → gates → stub score → policy → decision →
  active encrypted block; identical inputs produce identical decisions; the audit chain verifies; the
  Gate 1A checklist in [16 §44.1](16-phase-boundaries-and-roadmap.md#441-gate-checklists) is fully green.

---

## Backlog Summary

| Epic | Features | Stories | Status |
|---|---|---|---|
| P1.0 Gate and contract preparation | 3 | 7 | 5 done, 2 open |
| P1.1 Kernel | 5 | 14 | open |
| P1.2 Crypto library | 4 | 9 | open |
| P1.3 Verification and stand-ins | 4 | 11 | open |
| P1.4 Hard gates, scoring, policy | 3 | 6 | open |
| P1.5 Identity Block and biometric reference | 3 | 5 | open |
| **Total** | **22** | **52** | **5 done** |

## Open Decisions Blocking Stories

Per [16 §47](16-phase-boundaries-and-roadmap.md#47-open-decisions); none block the start of P1.1.

| Decision | Blocks | Needed by |
|---|---|---|
| OD-4 retention periods | P1.3 S8 defaults | Before raw-material purge defaults are fixed |
| OD-5 issuer-held templates acceptable | P1.5 S4 | Before Phase 1B transfer; a legal view is wanted earlier |
| OD-6 assurance level definitions | P1.5, Phase 1B issuance | Before issuance |
| OD-14 TTLs and attempt caps | P1.3 S4 caps | Defaults from the design used until confirmed |
